# Usage

## Building a tree

Trees are built with a `SubnetTreeBuilder` and queried as an immutable `SubnetTreeRS`.

Add networks in CIDR notation. A plain address is a host route (`/32` or `/128`). Host bits are
ignored, so `10.1.2.3/8` is stored as `10.0.0.0/8`.

```python
from pysubnettree_rs import SubnetTreeBuilder

builder = SubnetTreeBuilder()
builder.insert('10.0.0.0/8', {'asn': 64512})
builder['192.0.2.0/24'] = 'documentation'   # same as insert
builder.insert('2001:db8::/32')              # no value, lookups return None

# bulk loading is faster: from a mapping or an iterable of (network, value) pairs; all or
# nothing: if a pair is invalid or the iterable raises, the builder is left as it was
builder.insert_many({'198.51.100.0/24': 1, '203.0.113.0/24': 2})
builder.insert_many((row.network, row.value) for row in rows)

tree = builder.build()   # SubnetTreeRS: an immutable copy
del builder              # free the builder once it is no longer needed
```

Networks and lookup keys can also be given as `ipaddress` objects or as packed `bytes` (4 or 16
bytes). An `ipaddress` interface (`ip_interface('10.1.2.3/24')`) is both: as a lookup key it is
its address, while `insert`, `remove`, `has_network` and `get_exact` reject it with `TypeError`
rather than store a host route without its prefix. Pass `iface.network` or `iface.ip` instead.

`build()` copies the contents, so the builder stays usable and independent: later changes to
the builder do not affect the tree. While both exist, the data is in memory twice.

The builder supports the same lookups as the tree, for convenience while building. These take a
lock and compile pending modifications first, which costs `O(n)` after every modification. For
queries, use the built tree.

To modify an existing tree, get a builder: `tree.to_builder()`, or
`SubnetTreeBuilder.load(path)` for a saved one.

## Values

Each network has a value, or `None`. Supported values, nested in any combination up to 64
levels deep:

- `None`, `bool`, `int` (from -2^63 to 2^64 - 1), `float`, `str`, `bytes`
- `list` and `tuple`
- `dict` with `str` keys
- enum members (`Enum`, `StrEnum`, `IntEnum`, `Flag`, ...), stored by value: lookups return the
  member itself
- frozen dataclasses: `@dataclass(frozen=True)`, with all fields in `__init__`
- frozen pydantic models: `model_config = ConfigDict(frozen=True)`. They are stored by field
  name and validated by field name when restored, so field aliases work. This needs pydantic
  2.11 or newer; with older versions, models with aliases raise an error on insert. Models are
  stored as `model_dump(mode='json')`: a model with data this leaves out or changes raises
  `ValueError` on insert, for example a `SecretStr`, a value in an `exclude=True` field, a
  subclass instance in a field of the base class, or a `date` in an `Any` field. Private
  attributes are not stored

Anything else raises `TypeError` on insert. This ensures every tree can be saved to disk without
`pickle`, and every value comes back as what was inserted. Subclasses of the built-in types are
rejected for that reason, except enums: a `namedtuple`, an `OrderedDict` or a `str` subclass
would come back as a plain `tuple`, `dict` or `str`. Convert them to the base type first.
Mapping keys must be plain `str` (a `StrEnum` key would come back as a `str`). Inside pydantic
models, the model itself restores its fields, so this does not apply there.

### Values are read-only

Lookups return immutable objects: `list` and `tuple` come back as `tuple`, and `dict` comes back
as a read-only `types.MappingProxyType`. This applies inside dataclasses too. Equal values are
stored once and every lookup returns the same object, with no copying or conversion. Equality is
type-exact: `1`, `1.0` and `True` are kept apart, although Python considers them equal.

!!! note
    A `mappingproxy` is not a `dict`: `json.dumps` and `pickle` do not accept it. Use
    `dict(value)` if you need one.

    pydantic models rebuild their fields themselves, so a `list` field of a model is a `list`.
    Use `tuple[...]` fields to keep models immutable.

### Typed trees

```python
from dataclasses import dataclass

from pysubnettree_rs import SubnetTreeBuilder


@dataclass(frozen=True, slots=True)
class Route:
    asn: int
    country: str | None = None


builder = SubnetTreeBuilder(value_type=Route)   # mypy: SubnetTreeBuilder[Route]
builder['10.0.0.0/8'] = Route(asn=64512)
builder['192.0.2.0/24'] = 'x'                   # mypy error, TypeError at runtime
tree = builder.build()                          # mypy: SubnetTreeRS[Route]
route = tree['10.1.2.3']                        # mypy: Route | None
```

With `value_type`, every value must be an instance of that type, or `None`. Without it, any
supported value is accepted and type checkers see `Any`.

When the same dataclass or model instance is inserted for many networks, `insert_many` converts
it only once per batch of 16,384 networks, which matters for pydantic models (`model_dump` costs
~2 µs).

## Lookups

| Expression | Result when a network matches | Result when nothing matches |
|---|---|---|
| `tree[key]` | the value | `KeyError` |
| `tree.get(key, default=None)` | the value | `default` |
| `tree.lookup(key)` | `(network, value)` | `None` |
| `tree.lookup_all(key)` | all matching `[(network, value), ...]`, most specific first | `[]` |
| `key in tree` | `True` | `False` |

A network with no value matches and returns `None`. Use `tree[key]` or `key in tree` to tell
"matched, no value" apart from "no match".

A key that is not an IP address or network raises an error in every lookup, `in` included:
`ValueError` for a string that does not parse (`'foo' in tree`), `TypeError` for other types
(`None in tree`). A mistyped address fails loudly instead of reading as "not found".

If the key is a network, for example `'10.1.2.0/24'`, the result is the most specific stored
network that contains the whole key network.

IPv4-mapped IPv6 addresses and networks (`::ffff:192.0.2.1`, `::ffff:192.0.2.0/120`) are treated
as IPv4. As a consequence, IPv6 networks shorter than `/96` that cover the mapped range, such as
`::/0`, do not match IPv4-mapped addresses, and `::ffff:0:0/96` is the IPv4 network
`0.0.0.0/0`. (pysubnettree stores IPv4 inside one IPv6 tree and behaves differently here.)

Exact matches without longest prefix matching: `has_network(network)` and
`get_exact(network, default=None)`.

## Removing networks

On a builder:

```python
builder.remove('10.0.0.0/8')    # returns the value, KeyError if the network does not exist
del builder['192.0.2.0/24']
builder.clear()
```

## Saving and loading

```python
tree.dump('networks.pst')                 # atomic: a new temporary file, synced, then renamed
tree = SubnetTreeRS.load('networks.pst')
builder.dump('networks.pst')              # the same, without building a tree first

data = tree.to_bytes()
tree = SubnetTreeRS.from_bytes(data)

# data with dataclasses / pydantic models / enums: pass the classes, they are never imported by name
tree = SubnetTreeRS.load('routes.pst', value_type=Route, types=[Geo])

# to modify a saved tree, load it as a builder
builder = SubnetTreeBuilder.load('networks.pst')
```

Loading checks the checksum and the structure of the data and raises `ValueError` for corrupted
or invalid input, or for values that are not of `value_type`. Trees and builders also support
`pickle`.

`dump()` streams the data into the file, so writing needs little memory beyond the tree itself.
`build()` copies the contents of the builder (not the values, which are shared). To save a large
tree without querying it, call `dump()` on the builder.

### Lazy values

`SubnetTreeRS.load()` and `from_bytes()` do not build the Python objects of the values. A
value's object is built when a lookup first returns it, and the same object is returned from
then on (also when several threads ask for it at the same time). For a file where (almost) every
network has its own value, such as an IP-to-AS table built from a full BGP dump, this makes
loading more than 10× faster and saves the memory of all values that are never looked up:

```python
tree = SubnetTreeRS.load('ip2as.pst', value_type=Route)                # fast, nothing built yet
tree = SubnetTreeRS.load('ip2as.pst', value_type=Route, eager=True)    # builds all objects now
tree.materialize()                                                     # the same, later
```

Building an object runs Python code: the dataclass `__init__` and `__post_init__`, or pydantic
validators. With lazy loading, an exception raised there is raised by the lookup that first
returns the value, and again on the next attempt. Use `eager=True` to get such errors when
loading. `SubnetTreeBuilder.load()` always builds all objects, and `to_builder()` builds the
remaining ones.

A builder also builds a value's object only when a lookup first returns it, so filling a builder
to save it to a file does not keep an object per value. To raise errors early, `insert` and
`insert_many` build the object of each value that contains dataclasses or models once, and drop
it again.

## Threads

A `SubnetTreeRS` is immutable and uses no locks, so it can be shared between threads freely. On
free-threaded Python (3.14t), its lookups scale with the number of threads: about 7.6× on 8
threads for `in`, and about 6.4× for `get()`.

`get()` scales slightly less because all threads receive the *same* cached value objects, and
free-threaded CPython updates the reference counts of objects shared between threads
atomically. The same applies to the keys: threads iterating one shared list of key strings slow
each other down. Give each thread its own keys.

A `SubnetTreeBuilder` can also be used from several threads, but every call takes a lock. Its
lookups scale only to about 2.5–3.8× on 8 threads. Building the lookup structure and file I/O
release the GIL.

## Inspection

`len(tree)`, `iter(tree)` (networks as strings, IPv4 first, sorted), `tree.items()`,
`tree.stats()`, and `tree.memory_usage()`; the same on a builder.
