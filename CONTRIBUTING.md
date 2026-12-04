# Contributing to ImmutableLedger

Thank you for your interest in contributing to `ImmutableLedger`.

## Prerequisites

- [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0) or newer
- Git

## Building & Testing Locally

```bash
dotnet restore ImmutableLedger.sln
dotnet build ImmutableLedger.sln -c Release
dotnet test ImmutableLedger.sln -c Release
dotnet pack ImmutableLedger.sln -c Release
```

The repository builds with `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>` and `<Nullable>enable</Nullable>`, so please ensure your changes produce zero compiler warnings.

## Making Changes

1. Fork the repository and create a branch from `master`.
2. Keep pull requests focused on a single feature, storage provider improvement, or bug fix.
3. Add or update unit tests in `tests/ImmutableLedger.Tests` covering both the happy path and integrity/tamper-detection edge cases.
4. Do **not** alter the `v1` canonical hash format in `Sha256LedgerHashProvider` in a backwards-incompatible way — any new hashing scheme must introduce a new version tag or `ILedgerHashProvider` implementation so existing ledger streams remain verifiable.
5. Update relevant documentation (`README.md` or package-level `README.md` files) when adding options or behaviors.

## Reporting Security Issues

Please do not open a public issue for security vulnerabilities. Follow the instructions in [SECURITY.md](SECURITY.md).

## License

By contributing to `ImmutableLedger`, you agree that your contributions will be licensed under the [Apache License 2.0](LICENSE).
