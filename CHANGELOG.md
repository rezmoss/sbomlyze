# Changelog

## [0.9.3](https://github.com/rezmoss/sbomlyze/compare/v0.9.2...v0.9.3) (2026-12-20)


### Bug Fixes

* harden CLI, compliance, outputs and convert after audit ([#102](https://github.com/rezmoss/sbomlyze/issues/102)) ([769d446](https://github.com/rezmoss/sbomlyze/commit/769d4465830be39e55c77381acfc99f74f35b00e))

## [0.9.2](https://github.com/rezmoss/sbomlyze/compare/v0.9.1...v0.9.2) (2026-12-20)


### Bug Fixes

* resolve code scanning alerts ([fcf8468](https://github.com/rezmoss/sbomlyze/commit/fcf8468e683ac998ce83fcc1ddf55e85a84b9615))
* resolve code scanning alerts ([d5d72ac](https://github.com/rezmoss/sbomlyze/commit/d5d72ace30924735e3bd9ec49c8214f08e81dcce))

## [0.9.1](https://github.com/rezmoss/sbomlyze/compare/v0.9.0...v0.9.1) (2026-12-20)


### Bug Fixes

* bump Go to 1.26.12 for stdlib vulns ([fd568cd](https://github.com/rezmoss/sbomlyze/commit/fd568cd573036622ec85bf3bb4a0752d6bdb9929))
* bump Go to 1.26.12 for stdlib vulns ([455fd61](https://github.com/rezmoss/sbomlyze/commit/455fd610a09fb6dade037ec3e2920efb236f4ba9))

## [0.9.0](https://github.com/rezmoss/sbomlyze/compare/v0.8.1...v0.9.0) (2026-12-06)


### ⚠ BREAKING CHANGES

* CISA 2026 compliance scoring, compliance fixes, and release workflow hardening

### Features

* CISA 2026 compliance scoring, compliance fixes, and release workflow hardening ([37b165f](https://github.com/rezmoss/sbomlyze/commit/37b165fe88b29024e3c30825596ba8064ad7e266))

## [0.8.1](https://github.com/rezmoss/sbomlyze/compare/v0.8.0...v0.8.1) (2026-12-06)


### Bug Fixes

* **cli:** list md alias in --format help and error ([aa4ee4c](https://github.com/rezmoss/sbomlyze/commit/aa4ee4c88f32ae55716dfd2c2e691b016308f98a))
* **cli:** list md alias in --format help and error ([c0c3a5d](https://github.com/rezmoss/sbomlyze/commit/c0c3a5d066aebd059f46e9282a08422635f62e8a))
* reject unknown --format values and diff-only formats (sarif, junit, markdown/md, patch) on a single SBOM; these previously fell back to text and now exit 1 ([2bb8eec](https://github.com/rezmoss/sbomlyze/commit/2bb8eec87d7adee065408f66e9502131f95a0175))

## [0.8.0](https://github.com/rezmoss/sbomlyze/compare/v0.7.1...v0.8.0) (2026-11-09)


### Features

* **site:** real-world examples showcase; fix cross-format diff, Syft dependency direction, add deny_downgrades ([#81](https://github.com/rezmoss/sbomlyze/issues/81)) ([d997d43](https://github.com/rezmoss/sbomlyze/commit/d997d43c0fc545abc7a439979b240bd28b85e637))

## [0.7.1](https://github.com/rezmoss/sbomlyze/compare/v0.7.0...v0.7.1) (2026-11-08)


### Bug Fixes

* **diff:** resolve ecosystem for components without a PURL ([#79](https://github.com/rezmoss/sbomlyze/issues/79)) ([126308d](https://github.com/rezmoss/sbomlyze/commit/126308d42a042e49ad7fcefc23f833d70b479021))

## [0.7.0](https://github.com/rezmoss/sbomlyze/compare/v0.6.0...v0.7.0) (2026-11-08)


### Features

* occurrence matching, owned-file drift, per-ecosystem version ordering ([#77](https://github.com/rezmoss/sbomlyze/issues/77)) ([4874243](https://github.com/rezmoss/sbomlyze/commit/48742431b3daba8150a73746c413f8829242b97d))

## [0.6.0](https://github.com/rezmoss/sbomlyze/compare/v0.5.4...v0.6.0) (2026-11-01)


### Bug Fixes

* **web:** bind to loopback, block DNS rebinding, cap uploads ([#73](https://github.com/rezmoss/sbomlyze/issues/73)) ([1b086c8](https://github.com/rezmoss/sbomlyze/commit/1b086c8eabaf6688500cc9009ec0f3d3691a0ee4))

## [0.5.4](https://github.com/rezmoss/sbomlyze/compare/v0.5.3...v0.5.4) (2026-10-01)


### Bug Fixes

* **deps:** ship Go 1.25.14 toolchain and cyclonedx-go v0.12.0 ([#61](https://github.com/rezmoss/sbomlyze/issues/61)) ([8f8c8a0](https://github.com/rezmoss/sbomlyze/commit/8f8c8a052332d7f03605d94086cca1b38a84c3c1))

## [0.5.3](https://github.com/rezmoss/sbomlyze/compare/v0.5.2...v0.5.3) (2026-08-29)


### Bug Fixes

* sync action version metadata to v0.5.2 ([#51](https://github.com/rezmoss/sbomlyze/issues/51)) ([9662e6b](https://github.com/rezmoss/sbomlyze/commit/9662e6b13f556ac0efe50e472b5af32dcfe00f9a))

## [0.5.2](https://github.com/rezmoss/sbomlyze/compare/v0.5.1...v0.5.2) (2026-08-28)


### Bug Fixes

* **sbom:** guard nil SPDX packages and external refs (crashes found by new fuzzer); upgrade golang.org/x/text to v0.39.0 for GO-2026-5970 ([#50](https://github.com/rezmoss/sbomlyze/issues/50)) ([fdb5e2b](https://github.com/rezmoss/sbomlyze/commit/fdb5e2b99b7d7d162a0c269c7cd6c2da2f48b9c7))

## [0.5.1](https://github.com/rezmoss/sbomlyze/compare/v0.5.0...v0.5.1) (2026-08-09)


### Bug Fixes

* **sarif:** prevent cross-PR alert collisions ([#47](https://github.com/rezmoss/sbomlyze/issues/47)) ([4ade8dd](https://github.com/rezmoss/sbomlyze/commit/4ade8ddd3302ea3e247282f4ce2239d6625b6e5d))

## [0.5.0](https://github.com/rezmoss/sbomlyze/compare/v0.4.0...v0.5.0) (2026-08-09)


### Features

* **action:** add generated SBOM baseline providers ([02b36c3](https://github.com/rezmoss/sbomlyze/commit/02b36c355ccc967caa8aec364172f4724e9e8df0))
* **action:** add generated SBOM baseline providers ([1fcf995](https://github.com/rezmoss/sbomlyze/commit/1fcf9956e881bce60f9870aa484973fc766210b1))


### Bug Fixes

* **action:** correct Syft artifact baseline workflow ([3910c02](https://github.com/rezmoss/sbomlyze/commit/3910c0226072bc9cfbd4694bfb512763d5e36edb))
* **action:** correct Syft artifact baseline workflow ([4f81bdf](https://github.com/rezmoss/sbomlyze/commit/4f81bdfca566d57448489b85dd58d3a2300487ff))

## [0.4.0](https://github.com/rezmoss/sbomlyze/compare/v0.3.7...v0.4.0) (2026-08-09)


### Features

* **action:** add secure SBOM diff GitHub Action MVP ([fc7cbf4](https://github.com/rezmoss/sbomlyze/commit/fc7cbf4284b9704d1691111946a86e5cec30d7ec))
* **action:** add secure SBOM diff GitHub Action MVP ([6f00ac9](https://github.com/rezmoss/sbomlyze/commit/6f00ac9029063e85ec795de2ff501a64b4a832b5))
