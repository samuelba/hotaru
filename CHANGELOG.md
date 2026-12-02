# Changelog

## [0.3.0](https://github.com/samuelba/hotaru/compare/v0.2.2...v0.3.0) (2026-12-02)


### Features

* deb and rpm packages with apt and dnf repositories, pinging through a helper ([3c6314a](https://github.com/samuelba/hotaru/commit/3c6314a5f79b08b6f7091699f31b2cfe2fd1ddd3))
* **packaging:** add deb and rpm packages with apt and dnf repositories ([8ce9052](https://github.com/samuelba/hotaru/commit/8ce9052d16003e7bfd355af944d6f650ffa1b881))
* **scan:** ping through a helper process and give up all capabilities ([adaaeed](https://github.com/samuelba/hotaru/commit/adaaeed812169cc2f84037fedd3eff69eaccc09d))
* **update:** leave updates of the deb and rpm to apt and dnf ([8eccd46](https://github.com/samuelba/hotaru/commit/8eccd460c944412186aeac69c263348b3068a589))

## [0.2.2](https://github.com/samuelba/hotaru/compare/v0.2.1...v0.2.2) (2026-12-02)


### Bug Fixes

* **scan:** knock on a UDP port and show how to allow pings (@samuelba) ([55d80b4](https://github.com/samuelba/hotaru/commit/55d80b4e74e95a3cd0a1d8dea22f40f4959be0dd))

## [0.2.1](https://github.com/samuelba/hotaru/compare/v0.2.0...v0.2.1) (2026-12-02)


### Bug Fixes

* **desktop:** end the launch's busy cursor with its activation token (@samuelba) ([305c99b](https://github.com/samuelba/hotaru/commit/305c99b183305aa34cbb15985351a9cbcc9ea1c6))

## [0.2.0](https://github.com/samuelba/hotaru/compare/v0.1.0...v0.2.0) (2026-12-02)


### Features

* **scan:** find IPv6 devices on the networks you scan (@samuelba) ([5f1c3f1](https://github.com/samuelba/hotaru/commit/5f1c3f1fd4cd586a869a8294d3c4599a16b8e969))
* **ui:** clear the scan history from the sidebar (@samuelba) ([b68552e](https://github.com/samuelba/hotaru/commit/b68552e1bce8c13dac5cb17e8e070670ede29317))
* **ui:** click the past scan on screen again to go back to live (@samuelba) ([f48671f](https://github.com/samuelba/hotaru/commit/f48671f9c4d5f604ce9f18f2aedadf5623d6687e))
* **ui:** click the selected host again to close its details (@samuelba) ([f528ff0](https://github.com/samuelba/hotaru/commit/f528ff0dbf0acda632dc206b25dbb41a5f85ba3e))
* **ui:** compare two past scans from the history (@samuelba) ([59273ee](https://github.com/samuelba/hotaru/commit/59273eea881b8fd232a429599a10b702a45ae7d0))
* **ui:** scan the targets of a past scan again from its banner (@samuelba) ([86338dd](https://github.com/samuelba/hotaru/commit/86338ddbed29d5c157a7edc84dbd2b24cf9e4ab4))


### Bug Fixes

* drop binary service greetings and list hidden ports on hover (@samuelba) ([0efeaca](https://github.com/samuelba/hotaru/commit/0efeacaae7df30affa2e5bb7793eef0c8f371f56))
* **scan:** stop counting hosts up from stale ARP entries (@samuelba) ([ba13584](https://github.com/samuelba/hotaru/commit/ba1358441e090c55a3dc0271d9ddf1f91c10e31c))
* **scan:** wait 3 s for each port by default and offer 5 s and 10 s (@samuelba) ([06e5fcc](https://github.com/samuelba/hotaru/commit/06e5fccd4739d4824f5d5fe3f46c2f421b9acd32))
* **ui:** keep the device list's scrollbar beside the rows, not over them (@samuelba) ([1b2ab3d](https://github.com/samuelba/hotaru/commit/1b2ab3d8617ec72a7ea1b2cfe2967cdaca26da27))
* **ui:** sidebar layout (@samuelba) ([6dbcb5e](https://github.com/samuelba/hotaru/commit/6dbcb5ef3d6cc0c20e29979ea03f57d700d252b0))

## 0.1.0 (2026-12-01)


### Features

* add Hotaru, a friendly network scanner (@samuelba) ([f2952e7](https://github.com/samuelba/hotaru/commit/f2952e7d92cf633a24c1fe878c147b34cf86b009))
* **ui:** quick scan options in a popover with summary chips (@samuelba) ([f85c2a4](https://github.com/samuelba/hotaru/commit/f85c2a4b053edfccfba11c5b946ed4413ed13cb2))
* **ui:** save custom port lists under a name in the port menu (@samuelba) ([cbaba28](https://github.com/samuelba/hotaru/commit/cbaba28ea8ee5d8a5428384e8c5cb73b4fdaf086))


### Bug Fixes

* harden the scan engine and the window after review (@samuelba) ([4a20b35](https://github.com/samuelba/hotaru/commit/4a20b350b62fe4014aaadd1db86961892bb88c33))
* trust the real release key in the installer and the updater (@samuelba) ([0d09ec9](https://github.com/samuelba/hotaru/commit/0d09ec96c3811f3bcfa878d0abf45056f48047a3))
* **ui:** center rows and explain targets and port presets (@samuelba) ([3625756](https://github.com/samuelba/hotaru/commit/362575683c8c851e8714bcbddda40fccd101a2bb))
* **ui:** hide the port hint while the port menu is open (@samuelba) ([33d312b](https://github.com/samuelba/hotaru/commit/33d312bb79c556c4c155e5fb7067805ea4909be5))
* **ui:** list the ports of a preset as a table (@samuelba) ([f71edee](https://github.com/samuelba/hotaru/commit/f71edeeaf38eef8afc5f15f534398d52131f58c4))
