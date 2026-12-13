---
name: sh-kb-deserialization
description: "Knowledge base for finding insecure deserialization - untrusted data fed to object-deserialization APIs that can trigger RCE or object injection via gadget chains. Use when hunting deserialization issues. CWE-502, OWASP A08:2021-Software and Data Integrity Failures."
---

# Insecure Deserialization - Hunter Knowledge Base

Deserializing attacker-controlled bytes into live objects can execute code during reconstruction (magic
methods / gadget chains) or corrupt application state. Confirmed native-object deserialization of untrusted
input is typically critical (RCE).

## Procedure (do these in order)

All commands run from the target root. `G` means
`grep -rnE --exclude-dir={.git,node_modules,vendor,dist,build}`.

1. **Find every deserializer.**
   `G 'pickle\.loads?|cPickle|dill\.loads?|joblib\.load|torch\.load|yaml\.load\(|yaml\.unsafe_load|marshal\.loads?|shelve\.open|jsonpickle|readObject\(|ObjectInputStream|XMLDecoder|XStream|enableDefaultTyping|activateDefaultTyping|@JsonTypeInfo|unserialize\(|Marshal\.load|YAML\.load\(|Oj\.load|BinaryFormatter|NetDataContractSerializer|LosFormatter|ObjectStateFormatter|TypeNameHandling|JavaScriptSerializer|node-serialize|serialize-javascript|gob\.NewDecoder' .`
   One work-list row per hit: `file:line`, the call.
2. **Name the variant.** For each row decide from the call itself whether it is the unsafe form:
   `yaml.load` without `Loader=SafeLoader` (or `yaml.unsafe_load`); `torch.load` without `weights_only=True`;
   Jackson with default typing or `@JsonTypeInfo(use = Id.CLASS)`; Json.NET `TypeNameHandling` other than
   `None`; PHP `unserialize` without `allowed_classes => false`; any pickle, marshal, Java native, Ruby Marshal,
   BinaryFormatter call. Write `unsafe form` or `safe form (which)`.
3. **Trace the bytes backwards.** From the argument, follow assignments and callers until you reach one of:
   request body, parameter, cookie, header, uploaded file, queue message, cache or database value, a file on
   shared storage, or a constant or file shipped with the code. Write every hop as `file:line: what happens`.
4. **Who can write that origin?** For cache, queue, database and file origins, find the writer. If a request
   handler or another tenant can write there, the origin is untrusted (second-order). Write the writer's line.
5. **Is integrity checked first?** Look between origin and deserializer for an HMAC or signature check that
   happens **before** the load, and find where its key comes from (step 4 of `crypto`). A check after the
   load does not count.
6. **Config-level serializers.**
   `G 'SESSION_SERIALIZER|PickleSerializer|CELERY_ACCEPT_CONTENT|task_serializer|accept_content|serializer *[:=]|DEFAULT_TYPING|ViewState|machineKey|cookies_serializer' .`
   A framework set to pickle or marshal for sessions, cookies or task messages is a row for step 3 with the
   framework's store as origin.
7. **Missing check.** Import, restore and "load model" features: list them even when step 1 found no hit, and
   read how they parse the file.
8. **Variants and ledger.** For each candidate, grep the same helper and the same file format in all files.
   Write one `attempts.md` block per work-list row, including clean ones.

## Finding or not (decision table)

Take the first row that matches.

| # | What the code shows | Outcome |
|---|---|---|
| 1 | Unsafe form, bytes come from a request, upload, cookie or header, no verified signature before the load | candidate, 80+ |
| 2 | Unsafe form, bytes come from a cache, queue, database or shared file that a request handler or another tenant can write | candidate, 50 to 79 |
| 3 | Unsafe form behind a signature check whose key is a literal, a shipped default, or logged | candidate, 50 to 79 for the unsafe load (write a ledger note for `secrets`; do not file a second finding for the key) |
| 4 | Framework sessions, cookies or task messages configured with a pickle or marshal serializer | candidate, 50 to 79 (80+ when the signing key is weak or absent) |
| 5 | Polymorphic JSON or XML typing enabled and the document comes from a request | candidate, 50 to 79 (say that gadget availability was not checked) |
| 6 | Safe form: `yaml.safe_load`, `json.loads`, `torch.load(weights_only=True)`, `unserialize` with `allowed_classes => false`, Jackson without default typing, protobuf | clean (name the form) |
| 7 | Unsafe form, but the bytes are a constant or a file shipped with the code and no handler can write it | clean (name the origin) |
| 8 | Unsafe form behind a signature verified before the load with a key from a secret store | clean (name both lines) |
| 9 | The origin is a store whose writers you could not find | inconclusive: name the store |
| 10 | Otherwise | inconclusive: say which of steps 2 to 5 has no answer |

"Internal only" is not a clean reason by itself: apply row 2 and name who can write the store.

## Worked example

`app/importer.py` and `app/feature_flags.py`:

```python
# app/importer.py
 8  @bp.route("/settings/import", methods=["POST"])
 9  def import_settings():
10      raw = request.files["backup"].read()
11      settings = pickle.loads(raw)
12      apply_settings(g.user, settings)
13      return "", 204

# app/feature_flags.py
 4  def load_flags():
 5      with open(os.path.join(APP_DIR, "flags.yaml")) as fh:
 6          return yaml.load(fh, Loader=yaml.SafeLoader)
```

- Row `importer.py:11`: step 2 `unsafe form` (pickle). Step 3: `raw` at line 10 is the uploaded file. Step 5:
  no check before the load. Decision row 1: candidate, 80+.
- Row `feature_flags.py:6`: the grep matches `yaml.load(`, but step 2 says `safe form (SafeLoader)`, and the
  file ships with the code. Row 6: clean.

```json
{"id": "SH-DESERIALIZATION-001", "class": "deserialization", "title": "pickle.loads on an uploaded file in the settings import endpoint", "severity": "critical", "cwe": ["CWE-502"], "owasp": ["A08:2021-Software and Data Integrity Failures"], "file": "app/importer.py", "line": 11, "source": "app/importer.py:10 bytes of the file uploaded to POST /settings/import", "sink": "app/importer.py:11 pickle.loads on those bytes", "data_flow": [{"file": "app/importer.py", "line": 8, "note": "route POST /settings/import, any logged-in user"}, {"file": "app/importer.py", "line": 10, "note": "raw = request.files['backup'].read(): attacker-chosen bytes"}, {"file": "app/importer.py", "line": 11, "note": "pickle.loads(raw): no signature check, no restricted unpickler"}], "why_it_matters": "Unpickling attacker bytes runs code chosen by the attacker inside the application process.", "payload": "A pickle whose __reduce__ returns (os.system, ('id',)), uploaded as the backup file", "mitigation": "Export and import settings as JSON and validate the fields; never unpickle uploaded data.", "evidence": "app/importer.py:10\n    raw = request.files[\"backup\"].read()\napp/importer.py:11\n    settings = pickle.loads(raw)\nNot checked: whether the upload route is limited to admins by a gateway.", "confidence": 90, "status": "candidate"}
```

```
## [deserialization] app/feature_flags.py load_flags - run-20260101-000000 #2
- technique: grep deserializers, named the variant, traced the bytes to their origin
- scope: app/feature_flags.py:6 yaml.load
- result: clean
- notes: Loader=yaml.SafeLoader at app/feature_flags.py:6; input is flags.yaml shipped with the code
```

## Severity for this class

| What the load reaches | Severity |
|---|---|
| Native deserializer (pickle, Java native, Marshal, BinaryFormatter, unsafe YAML) on request data | critical |
| The same on data from a store an attacker can write, or behind a weak or leaked signing key | high |
| Polymorphic typing with no known gadget on the classpath; object or property injection with limited effect | high |
| Denial of service by nested or huge structures only | medium |

Reachability (from `<plugin_root>/references/severity-rubric.md` section 1, which wins over this table): the
severities above are for a route that needs NO login, unless the row says who can reach it. When any
signed-in user is needed, `critical` becomes `high` and the other values stay. When only an admin or an
internal caller can reach it, use one band lower than the signed-in value. Open registration still
counts as signed-in. This is the hunter's first severity; the verifier sets the final one from CVSS.

## Sinks by ecosystem (grep targets)
- **Python**: `pickle.load(s)`, `cPickle`, `yaml.load(` without `SafeLoader`, `jsonpickle.decode`,
  `shelve`, `dill`, `marshal.loads`, `pandas.read_pickle`, `numpy.load(allow_pickle=True)`.
- **Java**: `ObjectInputStream.readObject(`, `readUnshared`, XMLDecoder, XStream (default), Kryo,
  SnakeYAML `new Yaml().load(`, Jackson polymorphic typing (`enableDefaultTyping`/`@JsonTypeInfo`),
  Fastjson `parseObject` with autotype.
- **PHP**: `unserialize(` on user input (POP chains via `__wakeup`/`__destruct`).
- **Ruby**: `Marshal.load(`, `YAML.load(` (Psych, pre-safe), `Oj` in object mode.
- **.NET**: `BinaryFormatter.Deserialize`, `LosFormatter`, `NetDataContractSerializer`, `TypeNameHandling` in JSON.
- **Node**: `node-serialize` `unserialize(`, `funcster`, `serialize-javascript` misuse, `vm` on decoded input.
- **Go**: `encoding/gob` into `interface{}` is type-limited but DoS-prone; `yaml.Unmarshal` into `interface{}` then
  used to pick types or call functions; plugin/RPC decoders keyed by a client-supplied type name.
- **More Java**: `ObjectMapper.readValue` with a `Object`/`Serializable` target and default typing, `HessianInput`,
  `XMLDecoder`, `JNDI`/`InitialContext.lookup(user)` reached while deserializing, `SerializationUtils.deserialize`
  (Spring/Commons), RMI/JMX endpoints, JMS `ObjectMessage.getObject()`, Spring `HttpInvokerServiceExporter`, Java
  session stores (Redis/JDBC session replication), `ObjectInputStream` subclasses with a weak `resolveClass`.
- **More .NET**: `JavaScriptSerializer` with a `SimpleTypeResolver`, `ObjectStateFormatter`, ViewState with
  `enableViewStateMac=false` or a known/leaked machineKey, `DataContractSerializer` with attacker-chosen
  `KnownTypes`, `Json.NET` `TypeNameHandling` other than `None`, `XmlSerializer` with an attacker-chosen `Type`.
- **More PHP/Ruby**: `unserialize` reached via `phar://` wrapper on file functions (`file_exists`, `is_dir`,
  `getimagesize` on a user path), Laravel `decrypt()` with a leaked `APP_KEY`, Rails `Marshal`-backed cookies or
  cache with a leaked `secret_key_base`, `YAML.load_file`, `Oj.load` with `mode: :object`, `ERB`/`Psych` unsafe load.
- **Format-level**: `ruamel.yaml` with the unsafe loader, XML parsers building typed objects (XStream, JAXB with
  `xsi:type`), `JSON` libs honouring `@type`/`$type`/`__class__` keys (fastjson, jsonpickle, Json.NET).

## Variant hunting
Once one sink is found: grep every call of the same loader and the wrapper around it (`load_object`, `from_cache`,
`deserialize_job`); find every producer that writes the format (whoever can write the cache/queue/file owns the
sink); check sibling endpoints and message topics that share the consumer; check the same library elsewhere in the
monorepo or in other services reading the same queue; for Java, check which gadget libraries are on the classpath
(dependency manifests) to rate reachability; for PHP, list other file-system functions that accept `phar://`.

## Payloads / PoC
- Python pickle: a class with `__reduce__` returning `(os.system, ('id',))` - describe the gadget; do not
  ship a live malicious blob.
- Java: reference `ysoserial` gadget families (CommonsCollections, etc.) conceptually - the PoC is that the
  endpoint deserializes attacker bytes with vulnerable classpath gadgets present.
- PHP: craft a serialized object of a class with a dangerous `__destruct`/`__wakeup` (POP chain).
- Detection without RCE: send a malformed/DoS payload or an object of an unexpected type and observe
  type-confusion behavior.

## False-positive filters
- **Safe loaders**: `yaml.safe_load`, `SafeLoader`; JSON (`json.loads`, `JSON.parse` of plain data) with no
  polymorphic typing; protobuf/avro/thrift schema-bound decoders; `pickle` of a **trusted, integrity-checked**
  source only (e.g. a file the app itself wrote, signature-verified before load).
- Deserializer restricted by an allowlist of classes / `ObjectInputFilter` (Java) / custom `find_class`.
- Data is signed+verified (HMAC) *before* deserialization and the key is secret.
- The format is data-only: `json.loads`, `JSON.parse`, `yaml.safe_load`, protobuf; Jackson with typing off and a
  concrete target class; `ObjectMapper` with a `PolymorphicTypeValidator` allowlist; `torch.load(weights_only=True)`.
- Source is only writable by a trusted component (private queue on an isolated network, file the app itself
  wrote) AND you can name why an attacker cannot reach it; "internal" alone is weak, see second-order feeds.
- Real evidence of a finding: an attacker-reachable byte source flows to a native/polymorphic loader with no
  integrity check and no class allowlist. For Java/.NET/PHP, note which gadget-bearing libraries are present;
  absent any, rate as object injection or DoS and mark `needs-runtime`.

## Detection signals (for defenders)
- **Logs needed**: web/proxy/WAF logs (request body size, content type, cookie/param lengths), application error
  logs (deserialization exceptions with class names), queue/broker logs, EDR process-creation and network events
  on the application host, egress firewall or DNS logs.
- **Attempts**: spikes of `InvalidClassException`, `ClassNotFoundException`, `UnpicklingError`, `SerializationException`,
  `unserialize()` notices, ViewState MAC failures, or "type not allowed" errors tied to one source; request fields
  that start with serialization magic (Java `rO0`/`ac ed`, .NET `AAEAAAD`, PHP `O:`/`a:`, pickle protocol bytes)
  in places that normally carry plain tokens; oversized or deeply nested bodies.
- **Success**: the application runtime process (java, python, php-fpm, w3wp, node, ruby) spawning a shell,
  interpreter, `curl`/`wget`, `whoami`, `id`, or a network tool; first-ever outbound connection or DNS lookup from
  the app server to an unfamiliar host right after a deserialization-related request; new files in web or temp
  directories written by the app user.
- **Behaviour detection ideas**: (1) EDR parent-child rule: server/runtime process as parent of `sh`, `bash`,
  `cmd.exe`, `powershell.exe`, or download tools, correlated within seconds to an inbound request; (2) deserialization
  error burst from one client followed by a single successful request and new outbound connection from the host.
- **ATT&CK**: T1190 (Exploit Public-Facing Application), T1059 (Command and Scripting Interpreter) for the
  resulting execution, T1505.003 (Server Software Component: Web Shell) when a shell is dropped.

## CWE / OWASP / severity
CWE-502. OWASP A08:2021. Untrusted native deserialization with reachable gadgets -> **critical**;
object injection with limited impact -> high.

## Chaining hints
Deserialization RCE -> read `secrets`, pivot; often reachable via `access-control` gaps (an endpoint that
accepts serialized state); cache/queue poisoning feeds it a stored payload (second-order).

## Mitigation
Never deserialize untrusted data with native/polymorphic deserializers. Prefer schema-bound formats (JSON
without type info, protobuf). If unavoidable, sign+verify integrity with a secret key and restrict to an
allowlist of expected classes; disable polymorphic typing (Jackson `TypeNameHandling.None`, remove XStream
default). Keep gadget-prone libraries patched.
