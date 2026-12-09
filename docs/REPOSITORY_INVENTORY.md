# CyberPulse — Phase 01: Repository Inventory

All repositories were verified via GitHub REST API (`2026-12-08/09`). Promising lightweight repos were shallow-cloned (`git clone --depth 1`) into `D:\cyberpulse\upstream\`.

| Repository | Upstream URL | Commit | Size (KB) | License | Acquisition | Status |
| :--- | :--- | :--- | ---: | :--- | :--- | :--- |
| `frangelbarrera/aegistrace-threat-intelligence` | https://github.com/frangelbarrera/aegistrace-threat-intelligence | `f9640f9` | 651 | `MIT` | Shallow clone | Acquired |
| `abusech/URLhaus` | https://github.com/abusech/URLhaus | `7f63abe` | 31 | `None` | Shallow clone | Acquired |
| `abusech/ThreatFox` | https://github.com/abusech/ThreatFox | `f056d95` | 24 | `None` | Shallow clone | Acquired |
| `Dogra56/Cyber-Threat-Intelligence-Dashboard-Using-POWER-BI` | https://github.com/Dogra56/Cyber-Threat-Intelligence-Dashboard-Using-POWER-BI | `c5a7552` | 460 | `None` | Shallow clone | Acquired (Rejected for reuse) |
| `RahulprakashPagar/Cybersecurity-Threat-Analysis-dashboard-using-PowerBi` | https://github.com/RahulprakashPagar/Cybersecurity-Threat-Analysis-dashboard-using-PowerBi | `6f98d67` | 5,820 | `MIT` | Shallow clone | Acquired (Design ref) |
| `Shashwath-K/Cybersecurity-Demo-Dashboard` | https://github.com/Shashwath-K/Cybersecurity-Demo-Dashboard | `8e9b974` | 946 | `None` | Shallow clone | Acquired (Design ref) |
| `avatorl/Deneb-Vega-Templates` | https://github.com/avatorl/Deneb-Vega-Templates | `2f4a29c` | 1,398 | `MIT` | Shallow clone | Acquired |
| `MattRudy/PowerBI-ThemeTemplates` | https://github.com/MattRudy/PowerBI-ThemeTemplates | `6f4ffcf` | 241 | `Unlicense` | Shallow clone | Acquired |
| `microsoft/powerbi-modeling-mcp` | https://github.com/microsoft/powerbi-modeling-mcp | `9540a16` | 2,730 | `MIT` | Shallow clone | Acquired |
| `maxmind/GeoIP2-python` | https://github.com/maxmind/GeoIP2-python | N/A (PyPI) | 2,781 | `Apache-2.0` | `pip` (`geoip2 5.4.0`) | Installed in sandbox |
| `cisagov/kev-data` | https://github.com/cisagov/kev-data | N/A | 3,020 | `NOASSERTION` (US Gov) | Direct JSON API | Verified via `cisa.gov` |
| `miketigerblue/tiger2go` | https://github.com/miketigerblue/tiger2go | N/A | 5,442 | `Apache-2.0` | API metadata only | Rejected (Go stack) |
| `mitre-attack/mitreattack-python` | https://github.com/mitre-attack/mitreattack-python | N/A | 15,096 | `Apache-2.0` | API metadata only | Deferred (optional Phase 02+) |
| `data-goblin/power-bi-agentic-development` | https://github.com/data-goblin/power-bi-agentic-development | N/A | 16,082 | `GPL-3.0` | API metadata only | Reference only (`GPL-3.0`) |
| `deneb-viz/deneb` | https://github.com/deneb-viz/deneb | N/A | 16,024 | `MIT` | API metadata only | Use AppSource visual |
| `TabularEditor/TabularEditor` | https://github.com/TabularEditor/TabularEditor | N/A | 12,877 | `MIT` | API metadata only | Use release binary if needed |
| `DaxStudio/DaxStudio` | https://github.com/DaxStudio/DaxStudio | N/A | 46,143 | `NOASSERTION` | API metadata only | Use release binary if needed |
