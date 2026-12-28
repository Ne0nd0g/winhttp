# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](http://keepachangelog.com/en/1.0.0/)
and this project adheres to [Semantic Versioning](http://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Support an explicit HTTP proxy selected by the client's transport callback while retaining native automatic proxy selection when no callback is supplied.
- Document native loopback routing: on Windows Server 2022 build 20348, HTTP and HTTPS requests to a `127.0.0.1` origin went directly even with a working explicit proxy. The wrapper preserves native behavior and does not guarantee WinINet parity.

### Fixed

- Pass native NULL pointers for absent `WinHttpOpen` proxy and bypass arguments.

## 1.0.0 - 2024-02-07

- Initial release of the `winhttp` library
