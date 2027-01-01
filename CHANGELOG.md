# Changelog

## [0.5.1](https://github.com/samuelba/hotaru/compare/v0.5.0...v0.5.1) (2027-01-01)


### Bug Fixes

* **deps:** bump serde_json and yanked crates to clear cargo-deny advisories ([992369d](https://github.com/samuelba/hotaru/commit/992369d69ea235b205ab2ea318c46aac3d5473ba))
* **deps:** bump zbus to 6.12.0 to clear cargo-deny advisories ([2d4550d](https://github.com/samuelba/hotaru/commit/2d4550d2d2d92022c236d5c3fa0d9f6065c3077f))
* find the latest release with wget2 when installing ([7fbab52](https://github.com/samuelba/hotaru/commit/7fbab525253a4f1da91b51f4c9999b80fd47c588))
* find the latest release with wget2 when installing ([ba23b77](https://github.com/samuelba/hotaru/commit/ba23b7735526b29ed5ae62d6e6834d5d4a12b651))

## [0.5.0](https://github.com/samuelba/hotaru/compare/v0.4.0...v0.5.0) (2026-12-04)


### Features

* **networks:** list the tailnet and the subnets it routes (@samuelba) ([9bbaeef](https://github.com/samuelba/hotaru/commit/9bbaeef2e530bcfc5b02539c2d8d43d49e3645f2))

## [0.4.0](https://github.com/samuelba/hotaru/compare/v0.3.0...v0.4.0) (2026-12-03)


### Features

* **networks:** show each network's gateway and DNS servers (@samuelba) ([99a896f](https://github.com/samuelba/hotaru/commit/99a896ff619e249c48a6b219222fdafed12bb252))
* **networks:** watch the machine's networks and follow them (@samuelba) ([08fdc24](https://github.com/samuelba/hotaru/commit/08fdc24bab1be7106868496096063b72751c88ce))
* **scan:** read printers over IPP, cameras over RTSP, and SMB, RDP and VNC servers (@samuelba) ([9eaf87d](https://github.com/samuelba/hotaru/commit/9eaf87dd2c76b7b795d43d4a195262db1d100e3f))
* **scan:** search SSDP on each network scanned and flag remote targets (@samuelba) ([e91244e](https://github.com/samuelba/hotaru/commit/e91244e95d49ab0a42dd21a27127d12591ace5ee))
* **window:** reopen the window at the size it had when it was closed (@samuelba) ([4f9b046](https://github.com/samuelba/hotaru/commit/4f9b046256c7ff7299420575a8fd07773e53385d))
* **window:** toggle full screen with F11 and quit with Ctrl+Q (@samuelba) ([a0ab9d8](https://github.com/samuelba/hotaru/commit/a0ab9d8322b834c50ea517dac33ec18b06ec4665))


### Bug Fixes

* **networks:** list WireGuard links by the subnet routed through them (@samuelba) ([f5c9dc3](https://github.com/samuelba/hotaru/commit/f5c9dc362abe16ca8f3986ac43970a6215803cf5))

## [0.3.0](https://github.com/samuelba/hotaru/compare/v0.2.2...v0.3.0) (2026-12-02)


### Features

* **packaging:** add deb and rpm packages with apt and dnf repositories (@samuelba) ([8ce9052](https://github.com/samuelba/hotaru/commit/8ce9052d16003e7bfd355af944d6f650ffa1b881))
* **scan:** ping through a helper process and give up all capabilities (@samuelba) ([adaaeed](https://github.com/samuelba/hotaru/commit/adaaeed812169cc2f84037fedd3eff69eaccc09d))
* **update:** leave updates of the deb and rpm to apt and dnf (@samuelba) ([8eccd46](https://github.com/samuelba/hotaru/commit/8eccd460c944412186aeac69c263348b3068a589))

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
