# scanoss-api-types (Java)

Generated Java types for the [SCANOSS REST API](https://api.scanoss.com):
the request/response models the API is documented with, produced with
[openapi-generator](https://openapi-generator.tech) (`java`, `okhttp-gson`,
models only). Depend on them so your client (de)serializes against the exact
classes the API ships.

> **Generated — do not edit.** The classes under `com.scanoss.api.types` are
> produced from the API's OpenAPI contract and published here automatically on
> every API release. Hand edits will be overwritten.

## Install

Maven:

```xml
<dependency>
    <groupId>com.scanoss</groupId>
    <artifactId>scanoss-api-types</artifactId>
    <version>X.Y.Z</version>
</dependency>
```

Gradle:

```kotlin
implementation("com.scanoss:scanoss-api-types:X.Y.Z")
```

Requires Java 11+. Runtime dependencies: `gson`, `gson-fire`, `okio-jvm`.

## Versioning

Published on every `vX.Y.Z` tag of the API, **with the same version**:
`scanoss-api-types X.Y.Z` holds the types generated from API `vX.Y.Z`. Pin it
to the API version your client targets.

## Usage

```java
import com.scanoss.api.types.model.ScanEnvelope;

ScanEnvelope env = ScanEnvelope.fromJson(responseBody);
```

## License

[MIT](./LICENSE) © SCANOSS
