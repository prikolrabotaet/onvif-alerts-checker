"""PySide6 desktop interface."""

from __future__ import annotations

import socket
import threading

from PySide6.QtCore import QTimer, Signal, QObject
from PySide6.QtWidgets import (
    QApplication, QComboBox, QFormLayout, QGridLayout, QGroupBox, QHBoxLayout, QLabel, QLineEdit,
    QListWidget, QMainWindow, QMessageBox, QPushButton, QPlainTextEdit, QSpinBox,
    QTabWidget, QVBoxLayout, QWidget,
)

from .onvif import (
    DISCOVERY_GROUP, inspect_device, local_ips, parse_discovery_response, probe,
    probe_from, supported_alarms,
)
from .services import IpcService, NvrService, VENDOR_PROFILES


class Signals(QObject):
    event = Signal(dict, str)
    log = Signal(str)
    devices = Signal(list)
    discovery_message = Signal(str)
    inspect_result = Signal(str)
    alarms_result = Signal(str)


class NvrTab(QWidget):
    def __init__(self, signals: Signals):
        super().__init__(); self.signals = signals; self.service = None; self.found: list[dict] = []
        self.host = QLineEdit("0.0.0.0"); self.port = QSpinBox(); self.port.setRange(0, 65535); self.port.setValue(8088); self.interface = QComboBox(); self.interface.addItems(local_ips())
        self.url = QLabel("Not running"); self.devices = QListWidget(); self.discovery_log = QPlainTextEdit(); self.discovery_log.setReadOnly(True); self.events = QPlainTextEdit(); self.events.setReadOnly(True)
        self.raw = QPlainTextEdit(); self.raw.setReadOnly(True); self.inspect_output = QPlainTextEdit(); self.inspect_output.setReadOnly(True)
        self.alarms_output = QPlainTextEdit(); self.alarms_output.setReadOnly(True); self.alarms_output.setPlaceholderText("Click 'Inspect device' to list the alarm topics the camera can send.")
        self.inspect_url = QLineEdit(); self.inspect_url.setPlaceholderText("http://<device-ip>/onvif/device_service")
        self.inspect_user = QLineEdit(); self.inspect_password = QLineEdit(); self.inspect_password.setEchoMode(QLineEdit.Password)
        start = QPushButton("Start NVR receiver"); start.clicked.connect(self.toggle)
        discover = QPushButton("Discover ONVIF devices"); discover.clicked.connect(self.discover)
        inspect = QPushButton("Inspect device (raw ONVIF XML)"); inspect.clicked.connect(self.inspect)
        self.inspect_button = inspect
        form = QFormLayout(); form.addRow("HTTP bind address", self.host); form.addRow("HTTP port (0 = random)", self.port); form.addRow("Advertised network interface", self.interface); form.addRow("Callback URL", self.url)
        top = QHBoxLayout(); top.addWidget(start); top.addWidget(discover); top.addStretch()
        inspect_box = QGroupBox("Inspect a real camera / NVR (ONVIF client)")
        inspect_form = QFormLayout(inspect_box)
        inspect_form.addRow("Device service URL", self.inspect_url); inspect_form.addRow("Username (optional)", self.inspect_user); inspect_form.addRow("Password (optional)", self.inspect_password); inspect_form.addRow(inspect)
        left = QVBoxLayout(); left.addWidget(QLabel("Discovered devices (click to select for inspection)")); left.addWidget(self.devices); left.addWidget(QLabel("Discovery log")); left.addWidget(self.discovery_log); left.addWidget(QLabel("Parsed event log")); left.addWidget(self.events)
        self.raw_tabs = QTabWidget(); self.raw_tabs.addTab(self.raw, "Incoming SOAP/XML"); self.raw_tabs.addTab(self.inspect_output, "Device inspection"); self.raw_tabs.addTab(self.alarms_output, "Camera alarms")
        right = QVBoxLayout(); right.addWidget(QLabel("Raw SOAP/XML (full payload)")); right.addWidget(self.raw_tabs)
        panes = QHBoxLayout(); a=QWidget(); a.setLayout(left); b=QWidget(); b.setLayout(right); panes.addWidget(a, 1); panes.addWidget(b, 2)
        layout=QVBoxLayout(self); layout.addLayout(form); layout.addLayout(top); layout.addWidget(inspect_box); layout.addLayout(panes)
        self.start_button = start; signals.event.connect(self.on_event); signals.devices.connect(self.on_devices); signals.discovery_message.connect(self.discovery_log.appendPlainText); signals.inspect_result.connect(self.on_inspect_result); signals.alarms_result.connect(self.on_alarms_result)
        self.devices.currentRowChanged.connect(self.on_device_selected)

    def toggle(self):
        if self.service:
            self.service.stop(); self.service=None; self.start_button.setText("Start NVR receiver"); self.url.setText("Not running"); return
        try:
            self.service=NvrService(self.host.text(), self.port.value(), self.signals.event.emit); url=self.service.start(self.interface.currentText()); self.url.setText(url); self.start_button.setText("Stop NVR receiver")
        except OSError as exc: QMessageBox.critical(self, "Cannot start receiver", str(exc)); self.service=None

    def discover(self):
        threading.Thread(target=self._discover, daemon=True).start()

    def _discover(self):
        found=[]
        sock, interface_ip = probe_from(self.interface.currentText()); sock.settimeout(3.0)
        try:
            self.signals.discovery_message.emit(f"WS-Discovery probe (WS-Discovery 2005/04) sent from {interface_ip} to {DISCOVERY_GROUP[0]}:{DISCOVERY_GROUP[1]}")
            sock.sendto(probe(), DISCOVERY_GROUP)
            while True:
                try: data, addr=sock.recvfrom(65535)
                except socket.timeout: self.signals.discovery_message.emit("Discovery timeout: no more responses"); break
                text=data.decode("utf-8", "replace"); info = parse_discovery_response(text, addr[0])
                if info["fault"]:
                    self.signals.discovery_message.emit(f"Response from {addr[0]}: SOAP Fault: {info['fault']}")
                    continue
                found.append(info)
                details = []
                if info["name"]: details.append(f"name={info['name']}")
                if info["hardware"]: details.append(f"hardware={info['hardware']}")
                if info["mac"]: details.append(f"mac={info['mac']}")
                note = " (fallback URL, no XAddrs in response)" if info["fallback"] else ""
                self.signals.discovery_message.emit(f"Response from {addr[0]}: {' '.join(info['xaddrs'])}{note}" + (f" | {', '.join(details)}" if details else ""))
        finally: sock.close()
        self.signals.devices.emit(found)

    def on_devices(self, found):
        self.found = found or []
        self.devices.clear()
        if not self.found:
            self.devices.addItem("No ONVIF devices answered the probe"); return
        for info in self.found:
            name = info["name"] or info["hardware"] or "ONVIF device"
            label = f"{info['ip']}  {name}  {info['xaddr']}" + ("  [fallback]" if info["fallback"] else "")
            self.devices.addItem(label)
        if self.found:
            self.devices.setCurrentRow(0)

    def on_device_selected(self, row):
        if 0 <= row < len(self.found):
            self.inspect_url.setText(self.found[row]["xaddr"])

    def inspect(self):
        url = self.inspect_url.text().strip()
        if not url:
            QMessageBox.warning(self, "No device selected", "Select a discovered device or enter a device service URL."); return
        username, password = self.inspect_user.text(), self.inspect_password.text()
        self.inspect_button.setEnabled(False); self.inspect_output.setPlainText(f"Inspecting {url} ..."); self.alarms_output.setPlainText(f"Inspecting {url} ...")
        self.raw_tabs.setCurrentWidget(self.inspect_output)
        threading.Thread(target=self._inspect, args=(url, username, password), daemon=True).start()

    def _inspect(self, url, username, password):
        try:
            results = inspect_device(url, username, password)
            lines = [f"Device: {url}", ""]
            for item in results:
                lines.append(f"=== {item['name']} [HTTP {item['status']}] ===")
                lines.append(f"Summary: {item['summary']}")
                lines.append(item["xml"] or "(empty response)")
                lines.append("")
            self.signals.inspect_result.emit("\n".join(lines))
            self.signals.alarms_result.emit(self.format_alarms(url, results))
        except Exception as exc:
            self.signals.inspect_result.emit(f"Inspection failed: {exc}")
            self.signals.alarms_result.emit(f"Inspection failed: {exc}")

    @staticmethod
    def format_alarms(url: str, results: list[dict]) -> str:
        properties = next((item for item in results if item["name"] == "GetEventProperties"), None)
        if properties is None:
            return f"Device: {url}\n\nGetEventProperties was not requested."
        if properties["status"] != "200" or not properties["xml"].strip():
            return f"Device: {url}\n\nGetEventProperties failed: {properties['summary']}"
        if properties["summary"].startswith("SOAP Fault"):
            return f"Device: {url}\n\nGetEventProperties returned {properties['summary']}"
        alarms = supported_alarms(properties["xml"])
        if not alarms:
            return f"Device: {url}\n\nNo alarm-capable topics were advertised in GetEventProperties."
        lines = [f"Device: {url}", f"Alarm topics the camera can send (from GetEventProperties): {len(alarms)}", ""]
        for topic in alarms:
            data = ", ".join(f"{name}: {kind}" for name, kind in topic["data"])
            lines.append(f"{topic['topic']}  [{data}]")
        return "\n".join(lines)

    def on_inspect_result(self, text):
        self.inspect_output.setPlainText(text); self.inspect_button.setEnabled(True)

    def on_alarms_result(self, text):
        self.alarms_output.setPlainText(text); self.raw_tabs.setCurrentWidget(self.alarms_output)

    def on_event(self, event, raw):
        self.events.appendPlainText(f'[{event.get("received_at")}] {event.get("message_type", "event")} | {event.get("topic")} | {event.get("data")}')
        self.raw.setPlainText(raw)


class IpcTab(QWidget):
    def __init__(self, signals: Signals):
        super().__init__(); self.signals=signals; self.service=None; self.alarm_buttons=[]
        self.host=QLineEdit("0.0.0.0"); self.port=QSpinBox(); self.port.setRange(0,65535); self.port.setValue(80); self.interface=QComboBox(); self.interface.addItems(local_ips()); self.nvr=QLineEdit(); self.nvr.setPlaceholderText("Enter the NVR event callback URL shown by NVR Emulator"); self.nvr.setText("http://192.168.8.70:8088/onvif/events"); self.username=QLineEdit(); self.password=QLineEdit(); self.password.setEchoMode(QLineEdit.Password); self.url=QLabel("Not running")
        self.profile=QComboBox()
        for key, profile in VENDOR_PROFILES.items(): self.profile.addItem(profile["label"], key)
        self.profile.currentIndexChanged.connect(self.rebuild_alarms)
        start=QPushButton("Start IPC service"); start.clicked.connect(self.toggle)
        form=QFormLayout(); form.addRow("HTTP bind address",self.host); form.addRow("HTTP port (0 = random)",self.port); form.addRow("Advertised network interface",self.interface); form.addRow("Device profile (vendor emulation)",self.profile); form.addRow("Device service URL",self.url); form.addRow("NVR event URL",self.nvr); form.addRow("ONVIF username (optional)",self.username); form.addRow("ONVIF password (optional)",self.password)
        box=QGroupBox("Test alarms (profile-specific topics; hover a button to see the topic)"); self.alarm_layout=QGridLayout(box)
        custom=QGroupBox("Custom event"); cf=QFormLayout(custom); self.topic=QLineEdit("tns1:RuleEngine/Custom/Alarm"); self.data=QLineEdit("State=true"); cb=QPushButton("Send custom event"); cb.clicked.connect(self.custom_send); cf.addRow("Topic",self.topic); cf.addRow("Items (Name=value; ...)",self.data); cf.addRow(cb)
        self.log=QPlainTextEdit(); self.log.setReadOnly(True)
        layout=QVBoxLayout(self); layout.addLayout(form); layout.addWidget(start); layout.addWidget(box); layout.addWidget(custom); layout.addWidget(QLabel("Service log")); layout.addWidget(self.log)
        self.start_button=start; signals.log.connect(self.log.appendPlainText)
        self.rebuild_alarms()

    def current_profile(self):
        return VENDOR_PROFILES.get(self.profile.currentData(), VENDOR_PROFILES["generic"])

    def rebuild_alarms(self):
        for button in self.alarm_buttons: button.setParent(None); button.deleteLater()
        self.alarm_buttons = []
        columns = 4
        for index, (name, topic, items) in enumerate(self.current_profile()["alarms"]):
            button=QPushButton(name); button.setToolTip(f"{topic}\n" + ", ".join(f"{k}={v}" for k, v in items.items())); button.clicked.connect(lambda _=False,t=topic,i=dict(items):self.send(t,i)); self.alarm_layout.addWidget(button, index // columns, index % columns); self.alarm_buttons.append(button)

    def toggle(self):
        if self.service: self.service.stop(); self.service=None; self.start_button.setText("Start IPC service"); self.url.setText("Not running"); return
        try:
            profile_key = self.profile.currentData()
            self.service=IpcService(self.host.text(),self.port.value(),self.signals.log.emit,self.username.text(),self.password.text(),profile_key); url=self.service.start(self.interface.currentText()); self.url.setText(url); self.start_button.setText("Stop IPC service"); self.signals.log.emit(f"IPC service started at {url} (profile: {self.current_profile()['label']})")
        except OSError as exc: QMessageBox.critical(self,"Cannot start IPC service",str(exc)); self.service=None

    def send(self, topic, items):
        if not self.service: QMessageBox.warning(self,"IPC service is stopped","Start the IPC service first."); return
        self.service.send_event(topic,items,self.nvr.text().strip())
    def custom_send(self):
        items={}
        for part in self.data.text().split(";"):
            if "=" in part: k,v=part.split("=",1); items[k.strip()]=v.strip()
        self.send(self.topic.text().strip(),items)


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__(); self.setWindowTitle("ONVIF Device Lab"); self.resize(1200,800); signals=Signals(); tabs=QTabWidget(); tabs.addTab(NvrTab(signals),"NVR Emulator"); tabs.addTab(IpcTab(signals),"IPC Emulator"); self.setCentralWidget(tabs)

def main():
    app=QApplication([]); app.setApplicationName("ONVIF Device Lab"); window=MainWindow(); window.show(); app.exec()
