"""Small ONVIF SOAP, WS-Discovery and device inspection helpers."""

from __future__ import annotations

import hashlib
import http.client
import re
import secrets
import socket
import urllib.parse
import uuid
from datetime import datetime, timezone
from xml.etree import ElementTree as ET

SOAP_ENV = "http://www.w3.org/2003/05/soap-envelope"
WSD = "http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01"
WSD_ADDR = "http://www.w3.org/2005/08/addressing"
WSA_2004 = "http://schemas.xmlsoap.org/ws/2004/08/addressing"
WSD_2005 = "http://schemas.xmlsoap.org/ws/2005/04/discovery"
ONVIF_NETWORK = "http://www.onvif.org/ver10/network/wsdl"
ONVIF_EVENTS = "http://www.onvif.org/ver10/events/wsdl"
ONVIF_SCHEMA = "http://www.onvif.org/ver10/schema"
DISCOVERY_GROUP = ("239.255.255.250", 3702)


def soap(body: str, action: str | None = None) -> str:
    header = f'<a:Action xmlns:a="{WSD_ADDR}">{action}</a:Action>' if action else ""
    return f'<s:Envelope xmlns:s="{SOAP_ENV}"><s:Header>{header}</s:Header><s:Body>{body}</s:Body></s:Envelope>'


def probe(message_id: str | None = None) -> bytes:
    """Build an ONVIF WS-Discovery Probe.

    ONVIF devices (and ONVIF Core Specification) use the WS-Discovery 2005/04
    namespace. Newer 2009/01 probes are rejected with a SOAP Fault by many
    cameras (Raysharp/Panda, Dahua, Hikvision), so the legacy namespace is used.
    """
    message_id = message_id or f"urn:uuid:{uuid.uuid4()}"
    return f'''<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="{SOAP_ENV}" xmlns:a="{WSA_2004}" xmlns:d="{WSD_2005}" xmlns:dn="{ONVIF_NETWORK}">
<s:Header><a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action><a:MessageID>{message_id}</a:MessageID><a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To></s:Header>
<s:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></s:Body></s:Envelope>'''.encode()


def probe_from(interface_ip: str) -> tuple[socket.socket, str]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((interface_ip, 0))
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(interface_ip))
    return sock, interface_ip


def discovery_response(device_uuid: str, xaddr: str, relates_to: str = "", scopes: str | None = None) -> bytes:
    relates = f'<a:RelatesTo>{relates_to}</a:RelatesTo>' if relates_to else ""
    scopes = scopes or "onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/name/ONVIF_Device_Lab"
    return f'''<s:Envelope xmlns:s="{SOAP_ENV}" xmlns:a="{WSA_2004}" xmlns:d="{WSD_2005}" xmlns:dn="{ONVIF_NETWORK}">
<s:Header><a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches</a:Action><a:MessageID>urn:uuid:{uuid.uuid4()}</a:MessageID>{relates}</s:Header>
<s:Body><d:ProbeMatches><d:ProbeMatch><a:EndpointReference><a:Address>{device_uuid}</a:Address></a:EndpointReference><d:Types>dn:NetworkVideoTransmitter</d:Types><d:Scopes>{scopes}</d:Scopes><d:XAddrs>{xaddr}</d:XAddrs><d:MetadataVersion>1</d:MetadataVersion></d:ProbeMatch></d:ProbeMatches></s:Body></s:Envelope>'''.encode()


def local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def local_ips() -> list[str]:
    ips = set()
    try:
        probe_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe_sock.connect(("192.0.2.1", 9)); ips.add(probe_sock.getsockname()[0]); probe_sock.close()
    except OSError: pass
    ips.add("127.0.0.1")
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ips.add(info[4][0])
    except OSError:
        pass
    return sorted(ips, key=lambda value: value == "127.0.0.1")


def parse_discovery_response(text: str, ip: str) -> dict:
    """Parse a WS-Discovery response (ProbeMatches or SOAP Fault) from a device."""
    info = {
        "ip": ip, "xaddrs": [], "endpoint": "", "types": "", "scopes": [],
        "name": "", "hardware": "", "mac": "", "fault": "", "fallback": False,
    }
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        info["fault"] = "invalid XML response"
        return info
    for element in root.iter():
        name, value = local_name(element.tag), (element.text or "").strip()
        if name == "XAddrs" and value:
            info["xaddrs"].extend(value.split())
        elif name == "Address" and value and not info["endpoint"]:
            info["endpoint"] = value
        elif name == "Types" and value:
            info["types"] = value
        elif name == "Scopes" and value:
            info["scopes"] = value.split()
        elif name == "Text" and value and not info["fault"]:
            info["fault"] = value
    for scope in info["scopes"]:
        lower = scope.lower()
        if "/name/" in lower and not info["name"]:
            info["name"] = scope[lower.index("/name/") + len("/name/"):]
        elif "/hardware/" in lower and not info["hardware"]:
            info["hardware"] = scope[lower.index("/hardware/") + len("/hardware/"):]
        elif "/mac/" in lower and not info["mac"]:
            info["mac"] = scope[lower.index("/mac/") + len("/mac/"):]
    if not info["xaddrs"] and not info["fault"]:
        info["fallback"] = True
        info["xaddrs"] = [f"http://{ip}/onvif/device_service"]
    info["xaddr"] = info["xaddrs"][0] if info["xaddrs"] else ""
    return info


def parse_event(xml: str) -> dict[str, str]:
    result = {"received_at": datetime.now(timezone.utc).isoformat(), "topic": "", "source": "", "data": "", "message_type": ""}
    try: root = ET.fromstring(xml)
    except ET.ParseError: result["data"] = xml; return result
    for element in root.iter():
        name, text = local_name(element.tag), (element.text or "").strip()
        if name == "Topic" and text: result["topic"] = text
        elif name == "Message" and element.attrib.get("PropertyOperation"): result["message_type"] = element.attrib["PropertyOperation"]
        elif name in {"SimpleItem", "ElementItem"}:
            item = f'{element.attrib.get("Name", "item")}={element.attrib.get("Value", text)}'; result["data"] = f'{result["data"]}; {item}'.lstrip("; ")
        elif name == "Source" and text: result["source"] = text
    return result


def event_message(topic: str, items: dict[str, str], operation: str = "Changed", source: dict[str, str] | None = None) -> str:
    now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    source_values = "".join(f'<tt:SimpleItem Name="{k}" Value="{v}"/>' for k, v in (source or {}).items())
    values = "".join(f'<tt:SimpleItem Name="{k}" Value="{v}"/>' for k, v in items.items())
    return f'''<wsnt:NotificationMessage xmlns:wsnt="http://docs.oasis-open.org/wsn/b-2" xmlns:tt="{ONVIF_SCHEMA}"><wsnt:Topic Dialect="http://docs.oasis-open.org/wsn/t-1/TopicExpression/Concrete">{topic}</wsnt:Topic><wsnt:Message><tt:Message UtcTime="{now}" PropertyOperation="{operation}"><tt:Source>{source_values}</tt:Source><tt:Data>{values}</tt:Data></tt:Message></wsnt:Message></wsnt:NotificationMessage>'''


def parse_event_topics(xml: str) -> list[dict]:
    """Parse the TopicSet from a GetEventProperties response into a flat list.

    Each entry contains the topic path, its full tns1 topic name, source/data
    item descriptions and the IsProperty flag.
    """
    topics: list[dict] = []
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return topics
    topic_set = next((element for element in root.iter() if local_name(element.tag) == "TopicSet"), None)
    if topic_set is None:
        return topics

    def walk(element, path: list[str]) -> None:
        for child in element:
            name = local_name(child.tag)
            if name == "MessageDescription":
                source: list[tuple[str, str]] = []
                data: list[tuple[str, str]] = []
                for section in child:
                    section_name = local_name(section.tag)
                    target = data if section_name == "Data" else source if section_name == "Source" else None
                    if target is None:
                        continue
                    for item in section:
                        if local_name(item.tag) in {"SimpleItemDescription", "ElementItemDescription"}:
                            target.append((item.attrib.get("Name", ""), item.attrib.get("Type", "")))
                path_text = "/".join(path)
                topics.append({
                    "path": path_text,
                    "topic": f"tns1:{path_text}",
                    "source": source,
                    "data": data,
                    "is_property": child.attrib.get("IsProperty", "").lower() == "true",
                })
            else:
                walk(child, path + [name])

    walk(topic_set, [])
    return topics


def alarm_topics(topics: list[dict]) -> list[dict]:
    """Keep only topics that carry a boolean alarm/state item; duplicates removed."""
    result: list[dict] = []
    seen: set[tuple[str, tuple]] = set()
    for topic in topics:
        if not any(item_type.rsplit(":", 1)[-1].lower() == "boolean" for _name, item_type in topic["data"]):
            continue
        key = (topic["topic"], tuple(topic["data"]))
        if key in seen:
            continue
        seen.add(key)
        result.append(topic)
    return result


def supported_alarms(xml: str) -> list[dict]:
    """Return the alarm-capable topics advertised in a GetEventProperties response."""
    return alarm_topics(parse_event_topics(xml))


def send_udp(data: bytes, address: tuple[str, int] = DISCOVERY_GROUP, bind_ip: str = "0.0.0.0") -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        if bind_ip not in {"", "0.0.0.0"}: sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(bind_ip))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 4); sock.sendto(data, address)
    finally: sock.close()


class OnvifClient:
    """Minimal ONVIF SOAP client with HTTP Digest authentication."""

    def __init__(self, url: str, username: str = "", password: str = "", timeout: float = 6.0):
        self.url, self.username, self.password, self.timeout = url, username, password, timeout

    def call(self, body: str, url: str | None = None) -> tuple[int, str]:
        target = url or self.url
        envelope = soap(body)
        status, headers, text = self._post(target, envelope, {})
        if status == 401 and self.username:
            authorization = self._digest_header(headers.get("www-authenticate", ""), target)
            if authorization:
                status, headers, text = self._post(target, envelope, {"Authorization": authorization})
        return status, text

    def _post(self, target: str, envelope: str, extra_headers: dict[str, str]) -> tuple[int, dict[str, str], str]:
        parsed = urllib.parse.urlsplit(target)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        connection_class = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
        connection = connection_class(parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80), timeout=self.timeout)
        headers = {"Content-Type": "application/soap+xml; charset=utf-8"}
        headers.update(extra_headers)
        try:
            connection.request("POST", path, envelope.encode("utf-8"), headers)
            response = connection.getresponse()
            data = response.read().decode("utf-8", "replace")
            response_headers = {key.lower(): value for key, value in response.getheaders()}
            return response.status, response_headers, data
        except (OSError, http.client.HTTPException) as exc:
            return 0, {}, f"Connection failed: {exc}"
        finally:
            connection.close()

    def _digest_header(self, challenge: str, target: str) -> str:
        if "digest" not in challenge.lower():
            return ""
        fields = {key.lower(): value for key, value in re.findall(r'(\w+)="([^"]*)"', challenge)}
        fields.update({key.lower(): value for key, value in re.findall(r"(\w+)=([^,\s\"]+)", challenge) if key.lower() not in fields})
        realm, nonce, qop = fields.get("realm", ""), fields.get("nonce", ""), fields.get("qop", "")
        parsed = urllib.parse.urlsplit(target)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        algorithm = fields.get("algorithm", "MD5").upper()
        digest = hashlib.sha256 if algorithm.startswith("SHA-256") else hashlib.md5
        ha1 = digest(f"{self.username}:{realm}:{self.password}".encode()).hexdigest()
        ha2 = digest(f"POST:{path}".encode()).hexdigest()
        if qop:
            nc, cnonce = "00000001", secrets.token_hex(8)
            response = digest(f"{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}".encode()).hexdigest()
            value = f'Digest username="{self.username}", realm="{realm}", nonce="{nonce}", uri="{path}", qop={qop}, nc={nc}, cnonce="{cnonce}", response="{response}", algorithm={algorithm}'
        else:
            response = digest(f"{ha1}:{nonce}:{ha2}".encode()).hexdigest()
            value = f'Digest username="{self.username}", realm="{realm}", nonce="{nonce}", uri="{path}", response="{response}", algorithm={algorithm}'
        if fields.get("opaque"):
            value += f', opaque="{fields["opaque"]}"'
        return value


INSPECTION_REQUESTS: list[tuple[str, str, str]] = [
    ("GetSystemDateAndTime", "tds", '<tds:GetSystemDateAndTime xmlns:tds="http://www.onvif.org/ver10/device/wsdl"/>'),
    ("GetDeviceInformation", "tds", '<tds:GetDeviceInformation xmlns:tds="http://www.onvif.org/ver10/device/wsdl"/>'),
    ("GetServices", "tds", '<tds:GetServices xmlns:tds="http://www.onvif.org/ver10/device/wsdl"><tds:IncludeCapability>false</tds:IncludeCapability></tds:GetServices>'),
    ("GetCapabilities", "tds", '<tds:GetCapabilities xmlns:tds="http://www.onvif.org/ver10/device/wsdl"><tds:Category>All</tds:Category></tds:GetCapabilities>'),
    ("GetProfiles", "trt", '<trt:GetProfiles xmlns:trt="http://www.onvif.org/ver10/media/wsdl"/>'),
    ("GetEventProperties", "tev", '<tev:GetEventProperties xmlns:tev="http://www.onvif.org/ver10/events/wsdl"/>'),
    ("CreatePullPointSubscription", "tev", '<tev:CreatePullPointSubscription xmlns:tev="http://www.onvif.org/ver10/events/wsdl"><tev:InitialTerminationTime>PT60S</tev:InitialTerminationTime></tev:CreatePullPointSubscription>'),
]


def summarize_response(name: str, xml: str) -> str:
    """Return a short human-readable summary of an ONVIF response."""
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return xml.strip()[:200] or "(empty response)"
    values: dict[str, list[str]] = {}
    fault_texts: list[str] = []
    for element in root.iter():
        tag = local_name(element.tag)
        text = (element.text or "").strip()
        if text and tag in {"Manufacturer", "Model", "FirmwareVersion", "SerialNumber", "HardwareId", "Namespace", "XAddr", "Address", "Name", "token", "Uri"}:
            values.setdefault(tag, []).append(text)
        if tag == "Text" and text:
            fault_texts.append(text)
    if any(local_name(element.tag) == "Fault" for element in root.iter()):
        return "SOAP Fault: " + " | ".join(fault_texts) if fault_texts else "SOAP Fault"
    if name == "GetDeviceInformation":
        return f'{"/".join(values.get("Manufacturer", []))} {"/".join(values.get("Model", []))} firmware {"/".join(values.get("FirmwareVersion", []))} serial {"/".join(values.get("SerialNumber", []))}'
    if name == "GetServices":
        pairs = []
        services = [element for element in root.iter() if local_name(element.tag) == "Service"]
        for service in services:
            ns = next(((child.text or "").strip() for child in service if local_name(child.tag) == "Namespace"), "")
            addr = next(((child.text or "").strip() for child in service if local_name(child.tag) == "XAddr"), "")
            pairs.append(f"{ns.rsplit('/', 3)[-3] if ns else '?'} -> {addr}")
        return "; ".join(pairs)
    if name == "GetCapabilities":
        addresses = [f"{element.text.strip()}" for element in root.iter() if local_name(element.tag) == "XAddr" and element.text]
        return "XAddr: " + ", ".join(dict.fromkeys(addresses))
    if name == "GetProfiles":
        profiles = [element for element in root.iter() if local_name(element.tag) == "Profiles"]
        names = []
        for profile in profiles:
            token = profile.attrib.get("token", "?")
            title = next(((child.text or "").strip() for child in profile if local_name(child.tag) == "Name"), "")
            names.append(f"{title or token} ({token})")
        return "Profiles: " + ", ".join(names) if names else "No profiles"
    if name == "GetEventProperties":
        nodes = 0
        for element in root.iter():
            if local_name(element.tag) == "TopicSet":
                nodes = sum(1 for _ in element.iter()) - 1
                break
        alarms = supported_alarms(xml)
        return f"Event topic tree nodes: {nodes}; alarm topics: {len(alarms)}"
    if name == "CreatePullPointSubscription":
        address = next((t for t in values.get("Address", []) if t.startswith("http")), "")
        return f"Subscription: {address}" if address else "Subscription created (no address parsed)"
    if name == "GetSystemDateAndTime":
        return "Device time received"
    return "; ".join(f"{key}: {', '.join(items[:3])}" for key, items in list(values.items())[:4]) or "(ok)"


def inspect_device(url: str, username: str = "", password: str = "", timeout: float = 6.0) -> list[dict[str, str]]:
    """Run a standard ONVIF inspection sequence and return raw responses."""
    client = OnvifClient(url, username, password, timeout)
    results: list[dict[str, str]] = []
    for name, _prefix, body in INSPECTION_REQUESTS:
        status, text = client.call(body)
        results.append({"name": name, "status": str(status), "xml": text, "summary": summarize_response(name, text) if text else f"HTTP {status}"})
    return results
