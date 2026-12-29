"""Threaded HTTP and WS-Discovery services used by the desktop application."""

from __future__ import annotations

import base64
import hashlib
import http.client
import queue
import re
import secrets
import socket
import threading
import urllib.parse
import uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable

from .onvif import (
    DISCOVERY_GROUP, ONVIF_EVENTS, ONVIF_SCHEMA, SOAP_ENV, WSD_ADDR,
    discovery_response, event_message, parse_event, probe, send_udp,
)


# ---------------------------------------------------------------------------
# Vendor profiles
# ---------------------------------------------------------------------------

_COMMON_SOURCE = [
    ("VideoSourceConfigurationToken", "tt:ReferenceToken"),
    ("VideoAnalyticsConfigurationToken", "tt:ReferenceToken"),
    ("Rule", "xs:string"),
]


def _topic(path: str, *data: str, data_type: str = "tt:boolean") -> dict:
    return {"path": path, "source": _COMMON_SOURCE, "data": [(name, data_type) for name in data]}


VENDOR_PROFILES: dict[str, dict] = {
    "generic": {
        "label": "Generic ONVIF",
        "manufacturer": "ONVIF Device Lab",
        "model": "IPC Emulator",
        "firmware": "0.1.0",
        "hardware": "ONVIF-DEVICE-LAB",
        "scopes": "onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/name/ONVIF_Device_Lab onvif://www.onvif.org/hardware/ONVIF-DEVICE-LAB onvif://www.onvif.org/Profile/Streaming",
        "topics": [
            _topic("RuleEngine/CellMotionDetector/Motion", "IsMotion"),
            _topic("VideoSource/MotionAlarm", "State"),
            _topic("RuleEngine/LineDetector/Crossed", "IsPerimeterLineAlarm"),
            _topic("RuleEngine/FieldDetector/ObjectsInside", "IsInside"),
            _topic("RuleEngine/TamperDetector/Tamper", "IsTamper"),
        ],
        "alarms": [
            ("Motion", "tns1:RuleEngine/CellMotionDetector/Motion", {"IsMotion": "true"}),
            ("Motion end", "tns1:RuleEngine/CellMotionDetector/Motion", {"IsMotion": "false"}),
            ("Line crossing", "tns1:RuleEngine/LineDetector/Crossed", {"IsPerimeterLineAlarm": "true"}),
            ("Intrusion", "tns1:RuleEngine/FieldDetector/ObjectsInside", {"IsInside": "true"}),
            ("Tampering", "tns1:RuleEngine/TamperDetector/Tamper", {"IsTamper": "true"}),
        ],
    },
    "raysharp": {
        "label": "Raysharp / Panda (Origin)",
        "manufacturer": "PANDA",
        "model": "iCAM FXD8WM",
        "firmware": "V27.45.8.2.7.6-260806",
        "hardware": "IPCAMERA",
        "scopes": "onvif://www.onvif.org/type/Network_Video_Transmitter onvif://www.onvif.org/hardware/IPCAMERA onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/type/audio_encoder onvif://www.onvif.org/location/UNKNOWN onvif://www.onvif.org/name/IPC onvif://www.onvif.org/Hardware/IPC onvif://www.onvif.org/Profile/Streaming onvif://www.onvif.org/type/ptz onvif://www.onvif.org/Profile/G onvif://www.onvif.org/Profile/T onvif://www.onvif.org/Profile/M",
        "topics": [
            _topic("RuleEngine/CellMotionDetector/Motion", "IsMotion"),
            _topic("VideoSource/MotionAlarm", "State"),
            _topic("VideoSource/ImageTooBlurry", "State"),
            _topic("VideoSource/GlobalSceneChange", "State"),
            _topic("VideoSource/ImageTooDark", "State"),
            _topic("VideoSource/ImageTooBright", "State"),
            _topic("RuleEngine/LineDetector/Crossed", "IsPerimeterLineAlarm"),
            _topic("RuleEngine/IntrusionDetector/Intrusion", "IsIntrusionAlarm"),
            _topic("RuleEngine/RegionEntranceDetector/RegionEntrance", "IsRegionEntranceAlarm"),
            _topic("RuleEngine/RegionExitingDetector/RegionExiting", "IsRegionExitingAlarm"),
            _topic("RuleEngine/LoiteringDetector/ObjectIsLoitering", "IsLoitering"),
            _topic("RuleEngine/ObstructingDetector/Obstructed", "IsODAlarm"),
            _topic("RuleEngine/Recognition/Face", "IsFDAlarm", "Likelihood"),
        ],
        "alarms": [
            ("Motion", "tns1:RuleEngine/CellMotionDetector/Motion", {"IsMotion": "true"}),
            ("Motion end", "tns1:RuleEngine/CellMotionDetector/Motion", {"IsMotion": "false"}),
            ("MotionAlarm", "tns1:VideoSource/MotionAlarm", {"State": "true"}),
            ("MotionAlarm end", "tns1:VideoSource/MotionAlarm", {"State": "false"}),
            ("Line crossing", "tns1:RuleEngine/LineDetector/Crossed", {"IsPerimeterLineAlarm": "true"}),
            ("Intrusion", "tns1:RuleEngine/IntrusionDetector/Intrusion", {"IsIntrusionAlarm": "true"}),
            ("Tampering", "tns1:RuleEngine/ObstructingDetector/Obstructed", {"IsODAlarm": "true"}),
            ("Loitering", "tns1:RuleEngine/LoiteringDetector/ObjectIsLoitering", {"IsLoitering": "true"}),
            ("Face", "tns1:RuleEngine/Recognition/Face", {"IsFDAlarm": "true", "Likelihood": "95"}),
        ],
    },
    "dahua": {
        "label": "Dahua",
        "manufacturer": "Dahua",
        "model": "IPC-HFW2431S-S-S2",
        "firmware": "V2.840.15OG000.0.R",
        "hardware": "IPC-HFW2431S-S-S2",
        "scopes": "onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/name/Dahua onvif://www.onvif.org/hardware/IPC-HFW2431S-S-S2 onvif://www.onvif.org/Profile/Streaming onvif://www.onvif.org/Profile/G",
        "topics": [
            _topic("RuleEngine/CellMotionDetector/Motion", "IsMotion"),
            _topic("VideoSource/MotionAlarm", "State"),
            _topic("RuleEngine/LineDetector/Crossed", "ObjectId", data_type="tt:ObjectId"),
            _topic("RuleEngine/FieldDetector/ObjectsInside", "IsInside"),
            _topic("RuleEngine/TamperDetector/Tamper", "IsTamper"),
        ],
        "alarms": [
            ("Motion", "tns1:RuleEngine/CellMotionDetector/Motion", {"IsMotion": "true"}),
            ("Motion end", "tns1:RuleEngine/CellMotionDetector/Motion", {"IsMotion": "false"}),
            ("MotionAlarm", "tns1:VideoSource/MotionAlarm", {"State": "true"}),
            ("MotionAlarm end", "tns1:VideoSource/MotionAlarm", {"State": "false"}),
            ("Line crossing", "tns1:RuleEngine/LineDetector/Crossed", {"ObjectId": "1"}),
            ("Intrusion", "tns1:RuleEngine/FieldDetector/ObjectsInside", {"IsInside": "true"}),
            ("Tampering", "tns1:RuleEngine/TamperDetector/Tamper", {"IsTamper": "true"}),
        ],
    },
    "hikvision": {
        "label": "Hikvision",
        "manufacturer": "Hikvision",
        "model": "DS-2CD2143G2-I",
        "firmware": "V5.7.3 build 200220",
        "hardware": "DS-2CD2143G2-I",
        "scopes": "onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/name/Hikvision onvif://www.onvif.org/hardware/DS-2CD2143G2-I onvif://www.onvif.org/Profile/Streaming onvif://www.onvif.org/Profile/G",
        "topics": [
            _topic("RuleEngine/CellMotionDetector/Motion", "IsMotion"),
            _topic("VideoSource/MotionAlarm", "State"),
            _topic("RuleEngine/LineDetector/Crossed", "ObjectId", data_type="tt:ObjectId"),
            _topic("RuleEngine/FieldDetector/ObjectsInside", "IsInside"),
            _topic("RuleEngine/TamperDetector/Tamper", "IsTamper"),
        ],
        "alarms": [
            ("Motion", "tns1:RuleEngine/CellMotionDetector/Motion", {"IsMotion": "true"}),
            ("Motion end", "tns1:RuleEngine/CellMotionDetector/Motion", {"IsMotion": "false"}),
            ("MotionAlarm", "tns1:VideoSource/MotionAlarm", {"State": "true"}),
            ("MotionAlarm end", "tns1:VideoSource/MotionAlarm", {"State": "false"}),
            ("Line crossing", "tns1:RuleEngine/LineDetector/Crossed", {"ObjectId": "1"}),
            ("Intrusion", "tns1:RuleEngine/FieldDetector/ObjectsInside", {"IsInside": "true"}),
            ("Tampering", "tns1:RuleEngine/TamperDetector/Tamper", {"IsTamper": "true"}),
        ],
    },
}


# ---------------------------------------------------------------------------
# HTTP plumbing
# ---------------------------------------------------------------------------

class _TolerantReader:
    """Normalises CR CR LF line endings used by some NVR HTTP clients (Boost.Beast)."""

    def __init__(self, raw):
        self._raw = raw

    def readline(self, limit=-1):
        line = self._raw.readline(limit)
        if line.endswith(b"\r\r\n"):
            line = line[:-3] + b"\r\n"
        return line

    def read(self, size=-1):
        return self._raw.read(size)

    def __getattr__(self, name):
        return getattr(self._raw, name)


class _TolerantHandler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.rfile = _TolerantReader(self.rfile)


def _body(handler):
    return handler.rfile.read(int(handler.headers.get("Content-Length", "0"))).decode("utf-8", "replace")


def _reply(handler, xml: str, status=200):
    data = xml.encode(); handler.send_response(status); handler.send_header("Content-Type", "application/soap+xml; charset=utf-8"); handler.send_header("Content-Length", str(len(data))); handler.end_headers(); handler.wfile.write(data)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


class DiscoveryResponder:
    def __init__(self, host: str, xaddr: Callable[[], str], device_uuid: str, on_log: Callable[[str], None], scopes: Callable[[], str] | None = None):
        self.host, self.xaddr, self.device_uuid, self.on_log = host, xaddr, device_uuid, on_log; self.scopes = scopes; self.running = False; self.thread = None; self.sock = None

    def start(self):
        self.running = True; self.thread = threading.Thread(target=self._run, daemon=True); self.thread.start()

    def stop(self):
        self.running = False
        if self.sock:
            try: self.sock.close()
            except OSError: pass

    def _run(self):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP); self.sock = sock; sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); sock.bind(("", 3702))
            membership = socket.inet_aton(DISCOVERY_GROUP[0]) + socket.inet_aton(self.host if self.host not in {"", "0.0.0.0"} else "0.0.0.0")
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, membership); sock.settimeout(1)
            while self.running:
                try: data, addr = sock.recvfrom(65535)
                except socket.timeout: continue
                if b":Probe" not in data and b">Probe<" not in data: continue
                text = data.decode("utf-8", "replace"); message_id = ""
                marker = "<a:MessageID>"
                if marker in text: message_id = text.split(marker, 1)[1].split("<", 1)[0]
                scopes = self.scopes() if callable(self.scopes) else self.scopes
                response = discovery_response(self.device_uuid, self.xaddr(), message_id, scopes)
                sock.sendto(response, addr); self.on_log(f"WS-Discovery Probe from {addr[0]} -> ProbeMatches")
        except OSError as exc: self.on_log(f"WS-Discovery listener stopped: {exc}")


class NvrService:
    def __init__(self, host, port, on_event): self.host, self.port, self.on_event = host, port, on_event; self.server=None; self.callback_url=""; self.pull_queue=queue.Queue()
    def start(self, advertised_host: str) -> str:
        owner=self
        class Handler(_TolerantHandler):
            def log_message(self,*a): pass
            def do_POST(self):
                raw=_body(self); parsed=parse_event(raw); owner.on_event(parsed,raw); owner.pull_queue.put(raw)
                if "PullMessages" in raw: _reply(self,owner.pull_messages())
                elif "GetEventProperties" in raw: _reply(self,soap_event_properties(VENDOR_PROFILES["generic"]))
                elif "CreatePullPointSubscription" in raw: _reply(self,soap_subscription(owner.callback_url))
                else: _reply(self,soap_ack())
            def do_GET(self): _reply(self,"ONVIF Device Lab NVR event receiver",200)
        self.server=ThreadingHTTPServer((self.host,self.port),Handler); self.port=self.server.server_address[1]; self.callback_url=f"http://{advertised_host}:{self.port}/onvif/events"; threading.Thread(target=self.server.serve_forever,daemon=True).start(); return self.callback_url
    def stop(self):
        if self.server: self.server.shutdown(); self.server.server_close(); self.server=None
    def pull_messages(self):
        try: raw=self.pull_queue.get_nowait()
        except queue.Empty: raw=event_message("tns1:Device/Trigger/NoEvent",{})
        return f'<s:Envelope xmlns:s="{SOAP_ENV}" xmlns:tev="{ONVIF_EVENTS}"><s:Body><tev:PullMessagesResponse><tev:CurrentTime>{_iso(_utc_now())}</tev:CurrentTime><tev:TerminationTime>{_iso(_utc_now() + timedelta(hours=1))}</tev:TerminationTime>{raw}</tev:PullMessagesResponse></s:Body></s:Envelope>'


class IpcService:
    def __init__(self, host, port, on_log, username="", password="", profile="generic"):
        self.host,self.port,self.on_log=host,port,on_log; self.username,self.password=username,password; self.nonce=secrets.token_hex(16); self.server=None; self.discovery=None; self.device_uuid=f"urn:uuid:{uuid.uuid4()}"; self.event_queue=queue.Queue()
        self.profile_key = profile if profile in VENDOR_PROFILES else "generic"
        self.profile = VENDOR_PROFILES[self.profile_key]

    def authorized(self, handler, raw):
        if not self.username: return True
        header = handler.headers.get("Authorization", "")
        if header.startswith("Basic "):
            try: return base64.b64decode(header[6:]).decode() == f"{self.username}:{self.password}"
            except (ValueError, UnicodeError): return False
        if header.startswith("Digest "):
            fields = {}
            for part in header[7:].split(","):
                if "=" in part:
                    key, value = part.strip().split("=", 1); fields[key] = value.strip().strip('"')
            realm, nonce = "ONVIF Device Lab", fields.get("nonce", "")
            if fields.get("username") != self.username or fields.get("realm") != realm or fields.get("nonce") != nonce: return False
            method = handler.command; uri = fields.get("uri", ""); ha1 = hashlib.md5(f"{self.username}:{realm}:{self.password}".encode()).hexdigest(); ha2 = hashlib.md5(f"{method}:{uri}".encode()).hexdigest()
            if fields.get("qop"):
                expected = hashlib.md5(f'{ha1}:{nonce}:{fields.get("nc")}:{fields.get("cnonce")}:{fields.get("qop")}:{ha2}'.encode()).hexdigest()
            else: expected = hashlib.md5(f"{ha1}:{nonce}:{ha2}".encode()).hexdigest()
            return secrets.compare_digest(expected, fields.get("response", ""))
        return False
    @property
    def device_url(self): return f"http://{self.host}:{self.port}/onvif/device_service"
    def start(self, advertised_host: str) -> str:
        owner=self
        class Handler(_TolerantHandler):
            def log_message(self,*a): pass
            def do_GET(self):
                owner.on_log(f"NVR HTTP GET from {self.client_address[0]} {self.path}")
                _reply(self,"ONVIF Device Lab IPC Emulator",200)
            def do_POST(self):
                raw=_body(self)
                if not owner.authorized(self, raw):
                    nonce = owner.nonce
                    self.send_response(401); self.send_header("WWW-Authenticate", f'Basic realm="ONVIF Device Lab", Digest realm="ONVIF Device Lab", nonce="{nonce}", qop="auth"'); self.send_header("Content-Length", "0"); self.end_headers(); return
                owner.on_log(f"NVR request from {self.client_address[0]} {self.path}\n{raw}")
                action = soap_action(raw)
                base = f"http://{owner.advertised_host}:{owner.port}/onvif"
                if action == "GetSystemDateAndTime": _reply(self, system_date_time())
                elif action == "GetNetworkProtocols": _reply(self, network_protocols(owner.port))
                elif action == "GetServices": _reply(self, services_response(base, "IncludeCapability>true" in raw))
                elif action == "GetDeviceInformation": _reply(self, device_information(owner.device_uuid, owner.profile))
                elif action == "GetCapabilities": _reply(self, capabilities_response(base))
                elif action == "GetProfiles": _reply(self, profiles_response())
                elif action == "GetVideoSources": _reply(self, video_sources_response())
                elif action == "GetStreamUri": _reply(self, stream_uri_response(owner.advertised_host))
                elif action == "GetServiceCapabilities": _reply(self, soap_event_capabilities())
                elif action == "CreatePullPointSubscription": _reply(self, soap_subscription(f"http://{owner.advertised_host}:{owner.port}/onvif/subscription"))
                elif action == "PullMessages": _reply(self, owner.pull_messages(raw))
                elif action == "Renew": _reply(self, renew_response())
                elif action == "GetEventProperties": _reply(self, soap_event_properties(owner.profile))
                else: _reply(self, soap_ack())
        self.server=ThreadingHTTPServer((self.host,self.port),Handler); self.port=self.server.server_address[1]; self.advertised_host=advertised_host
        threading.Thread(target=self.server.serve_forever,daemon=True).start()
        self.discovery=DiscoveryResponder(self.host,lambda:f"http://{self.advertised_host}:{self.port}/onvif/device_service",self.device_uuid,self.on_log,lambda:self.profile["scopes"]); self.discovery.start(); threading.Thread(target=self.advertise,daemon=True).start(); return f"http://{advertised_host}:{self.port}/onvif/device_service"
    def stop(self):
        if self.discovery: self.discovery.stop(); self.discovery=None
        if self.server: self.server.shutdown(); self.server.server_close(); self.server=None
    def advertise(self):
        try: send_udp(discovery_response(self.device_uuid,f"http://{self.advertised_host}:{self.port}/onvif/device_service",scopes=self.profile["scopes"]),bind_ip=self.host)
        except OSError as exc: self.on_log(f"WS-Discovery announcement failed: {exc}")
    def pull_messages(self, raw=""):
        timeout = 0.0
        match = re.search(r"<(?:\w+:)?Timeout>\s*PT(\d+(?:\.\d+)?)S\s*</", raw)
        if match: timeout = min(float(match.group(1)), 8.0)
        try:
            notification = self.event_queue.get(timeout=timeout) if timeout > 0 else self.event_queue.get_nowait()
        except queue.Empty:
            notification = event_message("tns1:Device/Trigger/NoEvent", {})
        now = _utc_now()
        return f'<s:Envelope xmlns:s="{SOAP_ENV}" xmlns:tev="{ONVIF_EVENTS}" xmlns:wsnt="http://docs.oasis-open.org/wsn/b-2" xmlns:tt="{ONVIF_SCHEMA}" xmlns:tns1="http://www.onvif.org/ver10/topics"><s:Body><tev:PullMessagesResponse><tev:CurrentTime>{_iso(now)}</tev:CurrentTime><tev:TerminationTime>{_iso(now + timedelta(hours=1))}</tev:TerminationTime>{notification}</tev:PullMessagesResponse></s:Body></s:Envelope>'
    def send_event(self,topic,items,nvr_url="",source=None):
        notification=event_message(topic,items,source=source or self.default_source(topic)); self.event_queue.put(notification)
        if not nvr_url: return notification
        parsed=urllib.parse.urlsplit(nvr_url); conn=http.client.HTTPConnection(parsed.hostname,parsed.port or 80,timeout=3); envelope=f'<s:Envelope xmlns:s="{SOAP_ENV}"><s:Body>{notification}</s:Body></s:Envelope>'
        try: conn.request("POST",parsed.path or "/",envelope.encode(),{"Content-Type":"application/soap+xml"}); response=conn.getresponse(); result=f"HTTP {response.status} {response.reason}"
        except OSError as exc: result=f"Send failed: {exc}"
        finally: conn.close()
        self.on_log(f"Event sent: {topic}\n{result}\n{envelope}"); return envelope
    def default_source(self, topic):
        if "VideoSource/" in topic:
            return {"Source": "VS_1", "VideoAnalyticsConfigurationToken": "VAC_1", "Rule": "TestRule"}
        return {"VideoSourceConfigurationToken": "VSC_1", "VideoAnalyticsConfigurationToken": "VAC_1", "Rule": "TestRule"}


def soap_action(raw):
    match = re.search(r'<(?:\w+:)?Body[^>]*>\s*<(?:\w+:)?(\w+)', raw)
    return match.group(1) if match else ""

def system_date_time():
    now = _utc_now()
    return f'<s:Envelope xmlns:s="{SOAP_ENV}" xmlns:tds="http://www.onvif.org/ver10/device/wsdl" xmlns:tt="{ONVIF_SCHEMA}"><s:Body><tds:GetSystemDateAndTimeResponse><tds:SystemDateAndTime><tt:DateTimeType>NTP</tt:DateTimeType><tt:DaylightSavings>false</tt:DaylightSavings><tt:UTCDateTime><tt:Time><tt:Hour>{now.hour}</tt:Hour><tt:Minute>{now.minute}</tt:Minute><tt:Second>{now.second}</tt:Second></tt:Time><tt:Date><tt:Year>{now.year}</tt:Year><tt:Month>{now.month}</tt:Month><tt:Day>{now.day}</tt:Day></tt:Date></tt:UTCDateTime></tds:SystemDateAndTime></tds:GetSystemDateAndTimeResponse></s:Body></s:Envelope>'
def network_protocols(port): return f'<s:Envelope xmlns:s="{SOAP_ENV}" xmlns:tds="http://www.onvif.org/ver10/device/wsdl" xmlns:tt="http://www.onvif.org/ver10/schema"><s:Body><tds:GetNetworkProtocolsResponse><tds:NetworkProtocols><tt:Name>HTTP</tt:Name><tt:Enabled>true</tt:Enabled><tt:Port>{port}</tt:Port></tds:NetworkProtocols><tds:NetworkProtocols><tt:Name>RTSP</tt:Name><tt:Enabled>true</tt:Enabled><tt:Port>554</tt:Port></tds:NetworkProtocols></tds:GetNetworkProtocolsResponse></s:Body></s:Envelope>'
def services_response(base, include_capability=False):
    capabilities = "<tds:Capabilities/>" if include_capability else ""
    return f'<s:Envelope xmlns:s="{SOAP_ENV}" xmlns:tds="http://www.onvif.org/ver10/device/wsdl" xmlns:tt="http://www.onvif.org/ver10/schema"><s:Body><tds:GetServicesResponse><tds:Service><tds:Namespace>http://www.onvif.org/ver10/device/wsdl</tds:Namespace><tds:XAddr>{base}/device_service</tds:XAddr><tds:Version><tt:Major>2</tt:Major><tt:Minor>60</tt:Minor></tds:Version>{capabilities}</tds:Service><tds:Service><tds:Namespace>http://www.onvif.org/ver10/media/wsdl</tds:Namespace><tds:XAddr>{base}/media_service</tds:XAddr><tds:Version><tt:Major>2</tt:Major><tt:Minor>60</tt:Minor></tds:Version>{capabilities}</tds:Service><tds:Service><tds:Namespace>{ONVIF_EVENTS}</tds:Namespace><tds:XAddr>{base}/events_service</tds:XAddr><tds:Version><tt:Major>2</tt:Major><tt:Minor>60</tt:Minor></tds:Version>{capabilities}</tds:Service><tds:Service><tds:Namespace>http://www.onvif.org/ver20/analytics/wsdl</tds:Namespace><tds:XAddr>{base}/analytics_service</tds:XAddr><tds:Version><tt:Major>2</tt:Major><tt:Minor>60</tt:Minor></tds:Version>{capabilities}</tds:Service></tds:GetServicesResponse></s:Body></s:Envelope>'
def capabilities_response(base): return f'<s:Envelope xmlns:s="{SOAP_ENV}" xmlns:tds="http://www.onvif.org/ver10/device/wsdl"><s:Body><tds:GetCapabilitiesResponse><tds:Capabilities><tds:Device><tds:XAddr>{base}/device_service</tds:XAddr></tds:Device><tds:Media><tds:XAddr>{base}/media_service</tds:XAddr></tds:Media><tds:Events><tds:XAddr>{base}/events_service</tds:XAddr></tds:Events><tds:Analytics><tds:XAddr>{base}/analytics_service</tds:XAddr></tds:Analytics></tds:Capabilities></tds:GetCapabilitiesResponse></s:Body></s:Envelope>'
def profiles_response(): return '<s:Envelope xmlns:s="%s" xmlns:trt="http://www.onvif.org/ver10/media/wsdl" xmlns:tt="http://www.onvif.org/ver10/schema"><s:Body><trt:GetProfilesResponse><trt:Profiles token="Profile_1" fixed="true"><tt:Name>MainStream</tt:Name><tt:VideoSourceConfiguration token="VSC_1"><tt:Name>VSC</tt:Name><tt:UseCount>1</tt:UseCount><tt:SourceToken>VS_1</tt:SourceToken><tt:Bounds x="0" y="0" width="1920" height="1080"/></tt:VideoSourceConfiguration><tt:VideoEncoderConfiguration token="VEC_1"><tt:Name>VEC</tt:Name><tt:UseCount>1</tt:UseCount><tt:Encoding>H264</tt:Encoding><tt:Resolution><tt:Width>1920</tt:Width><tt:Height>1080</tt:Height></tt:Resolution></tt:VideoEncoderConfiguration><tt:VideoAnalyticsConfiguration token="VAC_1"><tt:Name>VAC</tt:Name><tt:UseCount>1</tt:UseCount></tt:VideoAnalyticsConfiguration><tt:MetadataConfiguration token="MC_1"><tt:Name>MC</tt:Name><tt:UseCount>1</tt:UseCount></tt:MetadataConfiguration></trt:Profiles></trt:GetProfilesResponse></s:Body></s:Envelope>' % SOAP_ENV
def video_sources_response(): return '<s:Envelope xmlns:s="%s" xmlns:trt="http://www.onvif.org/ver10/media/wsdl" xmlns:tt="http://www.onvif.org/ver10/schema"><s:Body><trt:GetVideoSourcesResponse><trt:VideoSources token="VS_1"><tt:Framerate>25</tt:Framerate><tt:Resolution><tt:Width>1920</tt:Width><tt:Height>1080</tt:Height></tt:Resolution></trt:VideoSources></trt:GetVideoSourcesResponse></s:Body></s:Envelope>' % SOAP_ENV
def stream_uri_response(host): return f'<s:Envelope xmlns:s="{SOAP_ENV}" xmlns:trt="http://www.onvif.org/ver10/media/wsdl" xmlns:tt="http://www.onvif.org/ver10/schema"><s:Body><trt:GetStreamUriResponse><trt:MediaUri><tt:Uri>rtsp://{host}:554/stream1</tt:Uri><tt:InvalidAfterConnect>false</tt:InvalidAfterConnect><tt:InvalidAfterReboot>false</tt:InvalidAfterReboot><tt:Timeout>PT60S</tt:Timeout></trt:MediaUri></trt:GetStreamUriResponse></s:Body></s:Envelope>'
def soap_event_capabilities(): return f'<s:Envelope xmlns:s="{SOAP_ENV}" xmlns:tev="{ONVIF_EVENTS}"><s:Body><tev:GetServiceCapabilitiesResponse><tev:Capabilities WSSubscriptionPolicySupport="true" WSPullPointSupport="true" WSRelayEventSupport="false" MaxNotificationProducers="1" MaxPullPoints="4" PersistentNotificationStorage="false"/></tev:GetServiceCapabilitiesResponse></s:Body></s:Envelope>'
def renew_response():
    now = _utc_now()
    return f'<s:Envelope xmlns:s="{SOAP_ENV}" xmlns:wsnt="http://docs.oasis-open.org/wsn/b-2"><s:Body><wsnt:RenewResponse><wsnt:TerminationTime>{_iso(now + timedelta(hours=1))}</wsnt:TerminationTime><wsnt:CurrentTime>{_iso(now)}</wsnt:CurrentTime></wsnt:RenewResponse></s:Body></s:Envelope>'
def soap_ack(): return f'<s:Envelope xmlns:s="{SOAP_ENV}"><s:Body><s:Response/></s:Body></s:Envelope>'


def _topic_tree(topics: list[dict]) -> dict:
    root: dict = {}
    for topic in topics:
        node = root
        parts = topic["path"].split("/")
        for index, part in enumerate(parts):
            entry = node.setdefault(part, {"children": {}, "topic": None})
            if index == len(parts) - 1: entry["topic"] = topic
            node = entry["children"]
    return root


def _render_topics(node: dict) -> str:
    out = []
    for name, entry in node.items():
        attrs = ' wstop:topic="true"' if entry["topic"] else ""
        inner = ""
        if entry["topic"]:
            topic = entry["topic"]
            source = "".join(f'<tt:SimpleItemDescription Name="{n}" Type="{t}"/>' for n, t in topic.get("source", []))
            data = "".join(f'<tt:SimpleItemDescription Name="{n}" Type="{t}"/>' for n, t in topic.get("data", []))
            inner += f'<tt:MessageDescription IsProperty="true"><tt:Source>{source}</tt:Source><tt:Data>{data}</tt:Data></tt:MessageDescription>'
        inner += _render_topics(entry["children"])
        out.append(f'<tns1:{name}{attrs}>{inner}</tns1:{name}>')
    return "".join(out)


def soap_event_properties(profile: dict | None = None):
    profile = profile or VENDOR_PROFILES["generic"]
    topic_set = _render_topics(_topic_tree(profile.get("topics", [])))
    return f'<s:Envelope xmlns:s="{SOAP_ENV}" xmlns:tev="{ONVIF_EVENTS}"><s:Body><tev:GetEventPropertiesResponse><tev:TopicNamespaceLocation>http://www.onvif.org/ver10/topics/topicns.xml</tev:TopicNamespaceLocation><tev:FixedTopicSet>true</tev:FixedTopicSet><tev:TopicSet xmlns:tns1="http://www.onvif.org/ver10/topics" xmlns:wstop="http://docs.oasis-open.org/wsn/t-1" xmlns:tt="{ONVIF_SCHEMA}">{topic_set}</tev:TopicSet><tev:MessageContentFilterDialect>http://www.onvif.org/ver10/tev/messageContentFilter/ItemFilter</tev:MessageContentFilterDialect><tev:MessageContentSchemaLocation>http://www.onvif.org/ver10/schema/</tev:MessageContentSchemaLocation></tev:GetEventPropertiesResponse></s:Body></s:Envelope>'


def soap_subscription(url):
    now = _utc_now()
    return f'<s:Envelope xmlns:s="{SOAP_ENV}" xmlns:wsnt="http://docs.oasis-open.org/wsn/b-2" xmlns:wsa5="{WSD_ADDR}" xmlns:tev="{ONVIF_EVENTS}"><s:Body><tev:CreatePullPointSubscriptionResponse><tev:SubscriptionReference><wsa5:Address>{url}</wsa5:Address></tev:SubscriptionReference><wsnt:CurrentTime>{_iso(now)}</wsnt:CurrentTime><wsnt:TerminationTime>{_iso(now + timedelta(hours=1))}</wsnt:TerminationTime></tev:CreatePullPointSubscriptionResponse></s:Body></s:Envelope>'


def device_information(device_uuid, profile: dict | None = None):
    profile = profile or VENDOR_PROFILES["generic"]
    return f'<s:Envelope xmlns:s="{SOAP_ENV}"><s:Body><tds:GetDeviceInformationResponse xmlns:tds="http://www.onvif.org/ver10/device/wsdl"><tds:Manufacturer>{profile["manufacturer"]}</tds:Manufacturer><tds:Model>{profile["model"]}</tds:Model><tds:FirmwareVersion>{profile["firmware"]}</tds:FirmwareVersion><tds:SerialNumber>LAB-{device_uuid[-12:]}</tds:SerialNumber><tds:HardwareId>{profile["hardware"]}</tds:HardwareId></tds:GetDeviceInformationResponse></s:Body></s:Envelope>'
