//! Conversion between Python objects and [`Value`]s.
//!
//! - [`Encoder`]: Python object → [`Value`]. Accepts `None`, `bool`, `int`, `float`, `str`,
//!   `bytes`, `list`/`tuple`, `dict` (and the read-only mappings returned by lookups) with `str`
//!   keys, enum members, frozen dataclasses and frozen pydantic models. Subclasses of the built-in
//!   types are rejected (except enums): they could not be restored. Object and enum type ids refer
//!   to the encoder's own (local) type list; they are mapped to the tree's type ids when the
//!   value is stored and encoded.
//! - [`build`]: [`Value`] → the read-only Python object returned by lookups: sequences become
//!   `tuple`, mappings `types.MappingProxyType`, dataclasses `cls(**fields)`, pydantic models
//!   `cls.model_validate(data)` and enum members `cls(value)`.

use pyo3::exceptions::{PyOverflowError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::type_object::PyTypeInfo;
use pyo3::types::{PyBool, PyBytes, PyDict, PyFloat, PyInt, PyList, PyMapping, PyString, PyTuple, PyType};

use crate::value::{Fields, MAX_DEPTH, TypeDesc, TypeKind, Value};

static MAPPING_PROXY: PyOnceLock<Py<PyType>> = PyOnceLock::new();
static ENUM: PyOnceLock<Py<PyType>> = PyOnceLock::new();
static DATACLASS_FIELDS: PyOnceLock<Py<PyAny>> = PyOnceLock::new();

/// `obj` as a `T`: with `exact`, only an instance of exactly `T`, not of a subclass.
fn cast<'a, 'py, T: PyTypeInfo>(obj: &'a Bound<'py, PyAny>, exact: bool) -> Option<&'a Bound<'py, T>> {
    if exact { obj.cast_exact::<T>().ok() } else { obj.cast::<T>().ok() }
}

fn type_name(obj: &Bound<'_, PyAny>) -> String {
    obj.get_type().name().map_or_else(|_| "?".to_owned(), |n| n.to_string())
}

/// A registered value type.
pub struct TypeInfo {
    pub cls: Py<PyType>,
    pub desc: TypeDesc,
    /// Dataclass init fields, in definition order (empty for pydantic models).
    fields: Vec<Py<PyString>>,
    /// Pydantic models: `model_validate` takes `by_name` (pydantic 2.11+). Models are stored by
    /// field name, so they are validated by name: field aliases may differ.
    by_name: bool,
}

impl TypeInfo {
    pub fn clone_ref(&self, py: Python<'_>) -> Self {
        Self {
            cls: self.cls.clone_ref(py),
            desc: self.desc.clone(),
            fields: self.fields.iter().map(|f| f.clone_ref(py)).collect(),
            by_name: self.by_name,
        }
    }
}

/// Classifies a class: `Some` for enums, (frozen) dataclasses and pydantic models, `None` for
/// other classes.
///
/// # Errors
/// `TypeError` for dataclasses/models which are not frozen or have fields excluded from
/// `__init__` (they could not be rebuilt).
pub fn classify(cls: &Bound<'_, PyType>) -> PyResult<Option<TypeInfo>> {
    let py = cls.py();
    let name = format!("{}.{}", cls.module()?, cls.qualname()?);
    if cls.is_subclass(ENUM.import(py, "enum", "Enum")?)? {
        let desc = TypeDesc { kind: TypeKind::Enum, name: name.into() };
        return Ok(Some(TypeInfo { cls: cls.clone().unbind(), desc, fields: Vec::new(), by_name: false }));
    }
    if cls.hasattr(pyo3::intern!(py, "__dataclass_fields__"))? {
        let frozen: bool = cls.getattr("__dataclass_params__")?.getattr("frozen")?.extract()?;
        if !frozen {
            return Err(PyTypeError::new_err(format!(
                "dataclass {name} must be frozen (@dataclass(frozen=True)), values are read-only"
            )));
        }
        let mut fields = Vec::new();
        for field in py.import("dataclasses")?.call_method1("fields", (cls,))?.try_iter()? {
            let field = field?;
            if !field.getattr("init")?.extract::<bool>()? {
                return Err(PyTypeError::new_err(format!(
                    "dataclass {name}: field {} has init=False and could not be restored",
                    field.getattr("name")?
                )));
            }
            fields.push(field.getattr("name")?.cast_into::<PyString>()?.unbind());
        }
        let desc = TypeDesc { kind: TypeKind::Dataclass, name: name.into() };
        return Ok(Some(TypeInfo { cls: cls.clone().unbind(), desc, fields, by_name: false }));
    }
    if is_model(cls)? {
        let frozen = cls.getattr("model_config")?.call_method1("get", ("frozen",))?.is_truthy()?;
        if !frozen {
            return Err(PyTypeError::new_err(format!(
                "pydantic model {name} must be frozen (model_config = ConfigDict(frozen=True)), values are read-only"
            )));
        }
        let validate = cls.getattr(pyo3::intern!(py, "model_validate"))?;
        let parameters = py.import("inspect")?.call_method1("signature", (validate,))?.getattr("parameters")?;
        let by_name = parameters.contains("by_name")?;
        let desc = TypeDesc { kind: TypeKind::Pydantic, name: name.into() };
        return Ok(Some(TypeInfo { cls: cls.clone().unbind(), desc, fields: Vec::new(), by_name }));
    }
    Ok(None)
}

/// Converts Python objects into [`Value`]s, collecting the types of objects it encounters.
#[derive(Default)]
pub struct Encoder {
    pub types: Vec<TypeInfo>,
}

impl Encoder {
    /// Local type id of an object's class, `None` if it is not an enum, dataclass or model.
    fn object_type(&mut self, obj: &Bound<'_, PyAny>) -> PyResult<Option<usize>> {
        let cls = obj.get_type();
        if let Some(pos) = self.types.iter().position(|t| t.cls.bind(obj.py()).is(&cls)) {
            return Ok(Some(pos));
        }
        Ok(classify(&cls)?.map(|info| {
            self.types.push(info);
            self.types.len() - 1
        }))
    }

    fn fields(&mut self, mapping: &Bound<'_, PyAny>, depth: usize, plain: bool) -> PyResult<Fields> {
        let mut fields = Vec::new();
        let items = if let Ok(d) = mapping.cast::<PyDict>() {
            d.items().into_any()
        } else {
            mapping.cast::<PyMapping>()?.items()?.into_any()
        };
        for item in items.try_iter()? {
            let (k, v): (Bound<'_, PyAny>, Bound<'_, PyAny>) = item?.extract()?;
            // keys are restored as str: a subclass (e.g. a StrEnum member) would be lost
            let Some(k) = cast::<PyString>(&k, !plain) else {
                return Err(PyTypeError::new_err(format!("mapping keys must be str, got {}", type_name(&k))));
            };
            fields.push((k.to_str()?.into(), self.encode_inner(&v, depth + 1, plain)?));
        }
        Ok(fields.into())
    }

    /// Converts a Python object.
    ///
    /// # Errors
    /// `TypeError` for unsupported types, `OverflowError` for integers out of range,
    /// `ValueError` for too deeply nested values; errors raised by `model_dump`.
    pub fn encode(&mut self, obj: &Bound<'_, PyAny>) -> PyResult<Value> {
        self.encode_inner(obj, 0, false)
    }

    /// `plain`: inside `model_dump` output, which only contains JSON types, and is restored by
    /// `model_validate`: subclasses of the built-in types are accepted there.
    fn encode_inner(&mut self, obj: &Bound<'_, PyAny>, depth: usize, plain: bool) -> PyResult<Value> {
        if depth > MAX_DEPTH {
            return Err(PyValueError::new_err(format!("values may not be nested deeper than {MAX_DEPTH} levels")));
        }
        if obj.is_none() {
            return Ok(Value::Null);
        }
        // only exact built-in types: a subclass would come back as its base type. Enums are
        // handled below, as registered types.
        let exact = !plain;
        // bool before int: bool is a subclass of int (and can not be subclassed itself)
        if let Ok(b) = obj.cast_exact::<PyBool>() {
            return Ok(Value::Bool(b.is_true()));
        }
        if let Some(i) = cast::<PyInt>(obj, exact) {
            if let Ok(v) = i.extract::<i64>() {
                return Ok(Value::Int(v));
            }
            return i
                .extract::<u64>()
                .map(Value::from_u64)
                .map_err(|_| PyOverflowError::new_err("integer values must fit into the range -2**63 .. 2**64 - 1"));
        }
        if let Some(f) = cast::<PyFloat>(obj, exact) {
            return Ok(Value::Float(f.value()));
        }
        if let Some(s) = cast::<PyString>(obj, exact) {
            return Ok(Value::Str(s.to_str()?.into()));
        }
        if let Some(b) = cast::<PyBytes>(obj, exact) {
            return Ok(Value::Bytes(b.as_bytes().into()));
        }
        if let Some(t) = cast::<PyTuple>(obj, exact) {
            let items = t.iter().map(|v| self.encode_inner(&v, depth + 1, plain)).collect::<PyResult<Vec<_>>>()?;
            return Ok(Value::Seq(items.into()));
        }
        if let Some(l) = cast::<PyList>(obj, exact) {
            let items = l.iter().map(|v| self.encode_inner(&v, depth + 1, plain)).collect::<PyResult<Vec<_>>>()?;
            return Ok(Value::Seq(items.into()));
        }
        // mappings: dict, and the read-only mappings returned by lookups (MappingProxyType)
        if cast::<PyDict>(obj, exact).is_some()
            || (!plain && obj.get_type().is(MAPPING_PROXY.import(obj.py(), "types", "MappingProxyType")?))
        {
            return Ok(Value::Map(self.fields(obj, depth, plain)?));
        }
        if !plain && let Some(id) = self.object_type(obj)? {
            let id32 = u32::try_from(id).expect("few types");
            let info = &self.types[id];
            let fields = match info.desc.kind {
                TypeKind::Enum => {
                    let value = obj.getattr(pyo3::intern!(obj.py(), "value"))?;
                    return Ok(Value::Enum(id32, Box::new(self.encode_inner(&value, depth + 1, false)?)));
                }
                TypeKind::Dataclass => {
                    let py = obj.py();
                    let names: Vec<Bound<'_, PyString>> = info.fields.iter().map(|f| f.bind(py).clone()).collect();
                    let mut fields = Vec::with_capacity(names.len());
                    for name in names {
                        let v = obj.getattr(&name)?;
                        fields.push((name.to_str()?.into(), self.encode_inner(&v, depth + 1, false)?));
                    }
                    fields.into()
                }
                TypeKind::Pydantic => {
                    let kwargs = PyDict::new(obj.py());
                    kwargs.set_item("mode", "json")?;
                    // by field name, also for models configured with `serialize_by_alias`: they
                    // are validated by name (see `TypeInfo::by_name`)
                    kwargs.set_item("by_alias", false)?;
                    let data = obj.call_method("model_dump", (), Some(&kwargs))?;
                    self.fields(&data, depth, true)?
                }
            };
            return Ok(Value::Object(id32, fields));
        }
        let builtin = obj.is_instance_of::<PyInt>()
            || obj.is_instance_of::<PyFloat>()
            || obj.is_instance_of::<PyString>()
            || obj.is_instance_of::<PyBytes>()
            || obj.is_instance_of::<PyTuple>()
            || obj.is_instance_of::<PyList>()
            || obj.is_instance_of::<PyDict>();
        if builtin {
            return Err(PyTypeError::new_err(format!(
                "unsupported value type {}: subclasses of built-in types (e.g. namedtuple, OrderedDict) \
                 could not be restored, convert them to their base type (enums are supported)",
                type_name(obj)
            )));
        }
        Err(PyTypeError::new_err(format!(
            "unsupported value type {}: supported are None, bool, int, float, str, bytes, list, tuple, \
             dict (str keys), enums, frozen dataclasses and frozen pydantic models",
            type_name(obj)
        )))
    }
}

/// Compares an inserted value with the object rebuilt from its encoding. Returns where they
/// differ (a path such as `.owner.name` or `[0]`, empty for the value itself), or `None` if the
/// value survives.
///
/// The documented conversions are no difference: outside of pydantic models `list` becomes
/// `tuple` and `dict` a read-only mapping. Everything else must have the same type and be equal.
/// Dataclasses and models are compared field by field. For models this includes the fields left
/// out of `model_dump` and the extra ones, but not private attributes: these are state, not data
/// (e.g. a lock, which never equals another one), and are not stored.
///
/// # Errors
/// Errors raised by the `__eq__` of a value.
pub fn difference(a: &Bound<'_, PyAny>, b: &Bound<'_, PyAny>) -> PyResult<Option<String>> {
    difference_inner(a, b, false)
}

/// `model`: inside a pydantic model, which restores the types of its fields itself.
fn difference_inner(a: &Bound<'_, PyAny>, b: &Bound<'_, PyAny>, model: bool) -> PyResult<Option<String>> {
    let py = a.py();
    if a.is(b) {
        return Ok(None);
    }
    let here = || Ok(Some(String::new()));
    let cls = a.get_type();
    let same_type = cls.is(b.get_type());
    if a.is_exact_instance_of::<PyList>() || a.is_exact_instance_of::<PyTuple>() {
        if !(same_type || !model && b.is_exact_instance_of::<PyTuple>()) || a.len()? != b.len()? {
            return here();
        }
        for (i, (x, y)) in a.try_iter()?.zip(b.try_iter()?).enumerate() {
            if let Some(path) = difference_inner(&x?, &y?, model)? {
                return Ok(Some(format!("[{i}]{path}")));
            }
        }
        return Ok(None);
    }
    let proxy = MAPPING_PROXY.import(py, "types", "MappingProxyType")?;
    if a.is_exact_instance_of::<PyDict>() || cls.is(proxy) {
        if !(same_type || !model && b.get_type().is(proxy)) || a.len()? != b.len()? {
            return here();
        }
        for item in a.call_method0(pyo3::intern!(py, "items"))?.try_iter()? {
            let (key, x): (Bound<'_, PyAny>, Bound<'_, PyAny>) = item?.extract()?;
            if !b.contains(&key)? {
                return here();
            }
            if let Some(path) = difference_inner(&x, &b.get_item(&key)?, model)? {
                return Ok(Some(format!("[{}]{path}", key.repr()?)));
            }
        }
        return Ok(None);
    }
    if !same_type {
        return here();
    }
    let field = |name: &Bound<'_, PyString>, model: bool| -> PyResult<Option<String>> {
        let path = difference_inner(&a.getattr(name)?, &b.getattr(name)?, model)?;
        Ok(path.map(|path| format!(".{name}{path}")))
    };
    if cls.hasattr(pyo3::intern!(py, "__dataclass_fields__"))? {
        for f in DATACLASS_FIELDS.import(py, "dataclasses", "fields")?.call1((&cls,))?.try_iter()? {
            if let Some(path) = field(&f?.getattr("name")?.cast_into::<PyString>()?, model)? {
                return Ok(Some(path));
            }
        }
        return Ok(None);
    }
    if is_model(&cls)? {
        for name in cls.getattr(pyo3::intern!(py, "model_fields"))?.try_iter()? {
            if let Some(path) = field(&name?.cast_into::<PyString>()?, true)? {
                return Ok(Some(path));
            }
        }
        let extra = pyo3::intern!(py, "model_extra");
        return difference_inner(&a.getattr(extra)?, &b.getattr(extra)?, true);
    }
    // a NaN does not equal itself
    if let (Ok(x), Ok(y)) = (a.cast::<PyFloat>(), b.cast::<PyFloat>())
        && x.value().is_nan()
        && y.value().is_nan()
    {
        return Ok(None);
    }
    if a.eq(b)? { Ok(None) } else { here() }
}

/// True for pydantic model classes (detected by their methods, pydantic is no dependency).
fn is_model(cls: &Bound<'_, PyType>) -> PyResult<bool> {
    let py = cls.py();
    Ok(cls.hasattr(pyo3::intern!(py, "model_validate"))? && cls.hasattr(pyo3::intern!(py, "model_dump"))?)
}

/// True for frozen dataclass / pydantic instances: immutable enough to cache their encoding by
/// identity during one `insert_many` call.
pub fn is_cacheable(obj: &Bound<'_, PyAny>) -> bool {
    let py = obj.py();
    let cls = obj.get_type();
    cls.hasattr(pyo3::intern!(py, "__dataclass_fields__")).unwrap_or(false)
        || cls.hasattr(pyo3::intern!(py, "model_dump")).unwrap_or(false)
}

/// Builds the read-only Python object for a value. `types[id]` resolves object type ids.
///
/// # Errors
/// Errors raised while constructing dataclasses / validating pydantic models.
pub fn build<'py>(py: Python<'py>, v: &Value, types: &[TypeInfo]) -> PyResult<Bound<'py, PyAny>> {
    build_inner(py, v, types, false)
}

/// `plain`: build `list`/`dict` (input for `model_validate`) instead of read-only types.
fn build_inner<'py>(py: Python<'py>, v: &Value, types: &[TypeInfo], plain: bool) -> PyResult<Bound<'py, PyAny>> {
    Ok(match v {
        Value::Null => py.None().into_bound(py),
        Value::Bool(b) => PyBool::new(py, *b).to_owned().into_any(),
        Value::Int(i) => i.into_pyobject(py)?.into_any(),
        Value::UInt(u) => u.into_pyobject(py)?.into_any(),
        Value::Float(f) => PyFloat::new(py, *f).into_any(),
        Value::Str(s) => PyString::new(py, s).into_any(),
        Value::Bytes(b) => PyBytes::new(py, b).into_any(),
        Value::Seq(items) => {
            let items = items.iter().map(|i| build_inner(py, i, types, plain)).collect::<PyResult<Vec<_>>>()?;
            if plain { PyList::new(py, items)?.into_any() } else { PyTuple::new(py, items)?.into_any() }
        }
        Value::Map(fields) => {
            let dict = build_dict(py, fields, types, plain)?;
            if plain {
                dict.into_any()
            } else {
                MAPPING_PROXY.import(py, "types", "MappingProxyType")?.call1((dict,))?
            }
        }
        Value::Enum(id, value) => types[*id as usize].cls.bind(py).call1((build_inner(py, value, types, false)?,))?,
        Value::Object(id, fields) => {
            let info = &types[*id as usize];
            let cls = info.cls.bind(py);
            match info.desc.kind {
                TypeKind::Dataclass => cls.call((), Some(&build_dict(py, fields, types, false)?))?,
                TypeKind::Pydantic => {
                    let data = build_dict(py, fields, types, true)?;
                    let kwargs = PyDict::new(py);
                    if info.by_name {
                        kwargs.set_item(pyo3::intern!(py, "by_name"), true)?;
                    }
                    cls.call_method("model_validate", (data,), Some(&kwargs))?
                }
                TypeKind::Enum => unreachable!("objects never refer to enum types"),
            }
        }
    })
}

fn build_dict<'py>(py: Python<'py>, fields: &Fields, types: &[TypeInfo], plain: bool) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(py);
    for (k, v) in fields {
        dict.set_item(PyString::new(py, k), build_inner(py, v, types, plain)?)?;
    }
    Ok(dict)
}
