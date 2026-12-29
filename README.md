# ONVIF Device Lab

A small desktop test tool for inspecting ONVIF alarms on a local network.

For now only tested on Raysharp IPCs annd NVRs.

It can act as:

- **NVR Emulator** - discovers ONVIF devices, hosts an event receiver, displays parsed notifications and the original XML.
- **IPC Emulator** - advertises a virtual ONVIF camera and provides buttons for sending motion, line-crossing, intrusion, tampering and custom events to an ONVIF NVR.

This project is intended for authorized local-network testing, interoperability checks and troubleshooting. It does not scan the Internet or bypass authentication.

## Requirements

- Windows, Linux or macOS
- Python 3.10+
- PySide6

```bash
python -m pip install -r requirements.txt
python -m onvif_device_lab
```

## Usage

### NVR Emulator

1. Open the **NVR Emulator** tab.
2. Select the local interface and click **Start NVR receiver**.
3. Click **Discover ONVIF devices**. Devices answering WS-Discovery (2005/04 namespace) are listed with their `XAddrs`, name, hardware and MAC scopes. If a device answers without `XAddrs`, the fallback URL `http://<ip>/onvif/device_service` is used.
4. Select a device to fill the **Device service URL** field, optionally enter ONVIF credentials and click **Inspect device (raw ONVIF XML)**. The inspector runs `GetSystemDateAndTime`, `GetDeviceInformation`, `GetServices`, `GetCapabilities`, `GetProfiles`, `GetEventProperties` and `CreatePullPointSubscription` (HTTP Digest or Basic auth on demand) and shows both a summary and the full raw XML of every response. The **Camera alarms** tab (after **Device inspection**) lists only the alarm topics the inspected device advertises in its `GetEventProperties` `TopicSet` (topics carrying a boolean alarm/state data item, e.g. `tns1:RuleEngine/CellMotionDetector/Motion  [IsMotion: xsd:boolean]`).
5. The receiver accepts ONVIF `Notify` requests at the displayed callback URL and shows both parsed fields and raw SOAP XML.

The receiver also answers a small set of ONVIF event requests (`GetEventProperties`, `CreatePullPointSubscription`, and `PullMessages`) so it can be used as a basic test endpoint by an IPC emulator.

### IPC Emulator

1. Open the **IPC Emulator** tab.
2. Pick a **Device profile** (`Generic ONVIF`, `Raysharp / Panda (Origin)`, `Dahua` or `Hikvision`). The profile controls `GetDeviceInformation`, WS-Discovery scopes, the event topic tree returned by `GetEventProperties` and the alarm buttons with vendor-specific topics and data items.
3. Set the HTTP bind address/port (default port 80, matching typical NVR camera settings) and click **Start IPC service**.
4. The service advertises itself through ONVIF WS-Discovery.
5. Add the shown device URL (or let the NVR discover the emulator) under the NVR's ONVIF / IP channel settings.
6. Press an alarm button. The event is queued for `PullMessages` (the emulator holds the request up to the NVR's requested timeout, so alarms are delivered immediately) and is also sent as a best-effort push notification when an NVR event URL is configured. **Motion end** buttons send the matching `false` value so alarm states can be closed explicitly.

Some NVRs (for example Panda/Raysharp with Boost.Beast) send HTTP headers terminated with `CR CR LF`; the built-in HTTP server tolerates this malformed line ending. For an NVR that requires credentials, enable the optional ONVIF username/password fields in the IPC tab (HTTP Digest and Basic are supported). The emulator intentionally starts without authentication to simplify lab testing.

A Panda/Raysharp NVR (tested with firmware 8.BSL ver.2) connects to an ONVIF channel with the sequence `GetNetworkProtocols` -> `GetServices` -> `GetProfiles` -> `GetVideoSources` -> `GetStreamUri` -> `GetSnapshotUri` -> `GetSystemDateAndTime` -> `GetServiceCapabilities` -> `CreatePullPointSubscription` and then polls `PullMessages` with `Timeout=PT8S`. For ONVIF channels that NVR records **motion** alarms from both `tns1:RuleEngine/CellMotionDetector/Motion` (`IsMotion=true`) and `tns1:VideoSource/MotionAlarm` (`State=true`) and closes them automatically after about 5 seconds; other ONVIF topics (line crossing, intrusion, face, etc.) were delivered and accepted by the NVR but not written to its alarm log. It never calls `GetEventProperties` and does not `Renew` the subscription, so the emulator keeps the subscription valid for one hour after creation.

## Notes on ONVIF interoperability

- **WS-Discovery namespace:** many cameras (Raysharp/Panda, Dahua, Hikvision) only answer probes in the legacy WS-Discovery 2005/04 namespace and return a SOAP Fault for 2009/01 probes. The tool uses 2005/04.
- **Event topics:** ONVIF event implementations differ between vendors. This tool deliberately keeps the complete SOAP envelope and event XML visible. Vendor profiles use the topics actually advertised by the devices (for example, Raysharp/Panda uses `tns1:RuleEngine/LineDetector/Crossed` with `IsPerimeterLineAlarm`, `tns1:RuleEngine/IntrusionDetector/Intrusion` with `IsIntrusionAlarm`, and `tns1:RuleEngine/ObstructingDetector/Obstructed` with `IsODAlarm`). The **Custom event** editor can be used to try any other vendor-specific topic or data payload.

The project is a diagnostic emulator, not a certified ONVIF product. Use it only on networks and devices you are authorized to test.

## Project layout

```text
onvif_device_lab/
  __main__.py       # python -m entry point
  app.py            # Qt desktop application
  onvif.py          # WS-Discovery and SOAP/XML helpers
  services.py       # HTTP NVR and IPC emulation services
requirements.txt
README.md
LICENSE
```

## License

MIT. See [LICENSE](LICENSE).
