# Changelog

## [0.3.0](https://github.com/faradayfan/unifi-flow-exporter/compare/v0.2.0...v0.3.0) (2026-12-21)


### Features

* **flow:** add a one-line message to each flow line ([e9e2230](https://github.com/faradayfan/unifi-flow-exporter/commit/e9e2230af4dc6fe928fd78d5e6ee8fc96742139e)), refs [#26](https://github.com/faradayfan/unifi-flow-exporter/issues/26) [#11](https://github.com/faradayfan/unifi-flow-exporter/issues/11)


### Bug Fixes

* **config:** treat the Loki tenant ID as a secret everywhere ([40a599b](https://github.com/faradayfan/unifi-flow-exporter/commit/40a599bb195e102f7bfd8bacfa0e83aa08e7bd72)), refs [#20](https://github.com/faradayfan/unifi-flow-exporter/issues/20)
* **metrics:** create the error and drop series at 0 from the start ([2e1590e](https://github.com/faradayfan/unifi-flow-exporter/commit/2e1590ec0e1c9c79b77afbb84e33526f901f4725)), refs [#8](https://github.com/faradayfan/unifi-flow-exporter/issues/8)
* **poller:** count one-second windows the gateway still caps ([666ee0d](https://github.com/faradayfan/unifi-flow-exporter/commit/666ee0d85af833edcc31816201032f2ff4ce5faa)), refs [#5](https://github.com/faradayfan/unifi-flow-exporter/issues/5)
* **poller:** let a running poll finish during shutdown ([8e51b39](https://github.com/faradayfan/unifi-flow-exporter/commit/8e51b39efbcd31f97e654578dacb2426eea3f5e5)), refs [#6](https://github.com/faradayfan/unifi-flow-exporter/issues/6)
* **poller:** remove stale state temp files on start ([22ee5fb](https://github.com/faradayfan/unifi-flow-exporter/commit/22ee5fb0eeeae6c02c1d9d9a15f49a0c72baf4f2)), refs [#17](https://github.com/faradayfan/unifi-flow-exporter/issues/17)
* **unifi:** log in again after a 403 on the flow request and back off on 429 ([a710c68](https://github.com/faradayfan/unifi-flow-exporter/commit/a710c681750f48f78daebde093a2ff9e9e311a88)), refs [#4](https://github.com/faradayfan/unifi-flow-exporter/issues/4)

## [0.2.0](https://github.com/faradayfan/unifi-flow-exporter/compare/v0.1.0...v0.2.0) (2026-12-19)


### Features

* authenticate with an API key as an alternative to username and password ([3ff5c84](https://github.com/faradayfan/unifi-flow-exporter/commit/3ff5c84da6b2c09cd81d79fc7d924d615be395eb)), refs [#25](https://github.com/faradayfan/unifi-flow-exporter/issues/25)

## 0.1.0 (2026-12-19)


### Features

* add outputs, metrics, configuration and end-to-end wiring ([8fd9134](https://github.com/faradayfan/unifi-flow-exporter/commit/8fd9134e36a1ddb79894044e17d0a9d4642129dc))
* add read-only UniFi flow client and fake gateway ([88bdee5](https://github.com/faradayfan/unifi-flow-exporter/commit/88bdee5025349ffb9f55cabf7716ae5655660322))
* **flow:** add versioned line schema and privacy modes ([f5a5d77](https://github.com/faradayfan/unifi-flow-exporter/commit/f5a5d77444885f7dd026f56ce65a3a310d2357de))
* **poller:** add windowed flow poller with update detection and state ([fc3ee95](https://github.com/faradayfan/unifi-flow-exporter/commit/fc3ee95836280d12434d51ccff7abf110ad1a841))
