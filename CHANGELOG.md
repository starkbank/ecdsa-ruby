# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and this project adheres to the following versioning pattern:

Given a version number MAJOR.MINOR.PATCH, increment:

- MAJOR version when **breaking changes** are introduced;
- MINOR version when **backwards compatible changes** are introduced;
- PATCH version when backwards compatible bug **fixes** are implemented.


## [Unreleased]

## [3.0.0] - 2026-12-17
### Added
- secp384r1 (P-384) curve, signing and verifying with SHA-384 by default

### Changed
- A secp384r1 curve registered by the caller now signs and verifies with SHA-384 when no hash is given; pass SHA-256 explicitly to keep the previous default
- nistName of the secp256r1 curve is now "P-256" (was "p-256"), matching the JWK crv value

## [2.1.0] - 2026-04-23
## Changed
- Security changes

## [2.0.0] - 2020-10-25
### Changed
- internal structure to use native ruby logic instead of openssl
### Added
- EllipticCurve::Curve.add() function to dynamically add curves to the library
- EllipticCurve::PublicKey.toCompressed() function to dump a public key in compressed format
- EllipticCurve::PublicKey.fromCompressed() function to read a public key in compressed format

## [0.0.5] - 2020-06-23
### Added
- first official version based on OpenSSL
