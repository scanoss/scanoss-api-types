# scanoss-api-types

Generated types for the [SCANOSS REST API](https://api.scanoss.com), one
directory per language. Every directory holds the request/response models the
API is documented with, generated from the same OpenAPI contract on every API
release.

| Language | Directory | Install |
|---|---|---|
| Go | [`go/`](./go) | `go get github.com/scanoss/scanoss-api-types/go@vX.Y.Z` |
| Java (11+) | [`java/`](./java) | `com.scanoss:scanoss-api-types:X.Y.Z` (Maven Central) |

> **Generated — do not edit.** This repository is published automatically from
> the API's release pipeline. Hand edits and pull requests are overwritten.

## Versioning

Every language is published on every API `vX.Y.Z` tag, **with the same
version**, so `X.Y.Z` always means "the types of API vX.Y.Z":

- Go: the module lives in `go/`, so its tags are `go/vX.Y.Z`; `go get` with
  `@vX.Y.Z` resolves them.
- Java: `com.scanoss:scanoss-api-types:X.Y.Z` on Maven Central.

## License

[MIT](./LICENSE) © SCANOSS
