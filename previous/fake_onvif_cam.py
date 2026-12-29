from http.server import BaseHTTPRequestHandler, HTTPServer
import re
from datetime import datetime, timezone

PC_IP = '192.168.8.70'
PORT = 8080

NS_SOAP    = "http://www." + "w3.org/2003/05/soap-envelope"
NS_TDS     = "http://www." + "onvif.org/ver10/device/wsdl"
NS_TRT     = "http://www." + "onvif.org/ver10/media/wsdl"
NS_TEV     = "http://www." + "onvif.org/ver10/events/wsdl"
NS_TAN     = "http://www." + "onvif.org/ver20/analytics/wsdl"
NS_TT      = "http://www." + "onvif.org/ver10/schema"
NS_WSA     = "http://www." + "w3.org/2005/08/addressing"
NS_WSNT    = "http://docs." + "oasis-open.org/wsn/b-2"
NS_TNS1    = "http://www." + "onvif.org/ver10/topics"
NS_DIALECT = "http://www." + "onvif.org/ver10/tev/topicExpression/ConcreteSet"

TEST_EVENTS = [
    ("tns1:RuleEngine/CellMotionDetector/Motion", "IsMotion", "true", "Детекция движения (стандартная)"),
    ("tns1:RuleEngine/TamperDetector/Tamper", "IsTamper", "true", "Саботаж / Закрытие объектива"),
    ("tns1:RuleEngine/LineDetector/Crossed", "ObjectId", "101", "Пересечение линии (Line Crossing)"),
    ("tns1:RuleEngine/FieldDetector/ObjectsInside", "IsInside", "true", "Вторжение в область (Intrusion)"),
    ("tns1:RuleEngine/MyRuleDetector/FaceDetect", "State", "true", "Детекция лица (вариант 1 - MyRuleDetector)"),
    ("tns1:VideoAnalytics/FaceDetection/FaceDetected", "IsDetected", "true", "Детекция лица (вариант 2 - VideoAnalytics)"),
]

event_index = 0

class ONVIFSniffer(BaseHTTPRequestHandler):
    def do_POST(self):
        content_len = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(content_len).decode('utf-8', errors='ignore')
        
        match = re.search(r'<(?:\w+:)?Body>\s*<(?:\w+:)?(\w+)', body)
        action = match.group(1) if match else "Unknown"
        
        if action == "PullMessages":
            print("[POLLING] NVR запросил события (PullMessages)...")
        else:
            print(f"\n[ЗАПРОС ОТ NVR] URL: {self.path} | Метод: {action}")

        response_xml = self.build_response(action)
        self.send_response(200)
        self.send_header('Content-Type', 'application/soap+xml; charset=utf-8')
        self.send_header('Content-Length', str(len(response_xml.encode('utf-8'))))
        self.end_headers()
        self.wfile.write(response_xml.encode('utf-8'))

    def build_response(self, action):
        global event_index
        base = f"http://{PC_IP}:{PORT}/onvif"
        now_utc = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

        if "GetSystemDateAndTime" in action:
            return f"""<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="{NS_SOAP}" xmlns:tds="{NS_TDS}" xmlns:tt="{NS_TT}">
  <soap:Body><tds:GetSystemDateAndTimeResponse><tds:SystemDateAndTime>
    <tt:DateTimeType>NTP</tt:DateTimeType><tt:DaylightSavings>false</tt:DaylightSavings>
    <tt:UTCDateTime><tt:Time><tt:Hour>12</tt:Hour><tt:Minute>0</tt:Minute><tt:Second>0</tt:Second></tt:Time>
    <tt:Date><tt:Year>2026</tt:Year><tt:Month>12</tt:Month><tt:Day>22</tt:Day></tt:Date></tt:UTCDateTime>
  </tds:SystemDateAndTime></tds:GetSystemDateAndTimeResponse></soap:Body>
</soap:Envelope>"""

        elif "GetNetworkProtocols" in action:
            return f"""<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="{NS_SOAP}" xmlns:tds="{NS_TDS}" xmlns:tt="{NS_TT}">
  <soap:Body><tds:GetNetworkProtocolsResponse>
    <tds:NetworkProtocols><tt:Name>HTTP</tt:Name><tt:Enabled>true</tt:Enabled><tt:Port>{PORT}</tt:Port></tds:NetworkProtocols>
    <tds:NetworkProtocols><tt:Name>RTSP</tt:Name><tt:Enabled>true</tt:Enabled><tt:Port>554</tt:Port></tds:NetworkProtocols>
  </tds:GetNetworkProtocolsResponse></soap:Body>
</soap:Envelope>"""

        elif "GetServices" in action:
            return f"""<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="{NS_SOAP}" xmlns:tds="{NS_TDS}" xmlns:tt="{NS_TT}">
  <soap:Body><tds:GetServicesResponse>
    <tds:Service><tds:Namespace>{NS_TDS}</tds:Namespace><tds:XAddr>{base}/device_service</tds:XAddr><tds:Version><tt:Major>2</tt:Major><tt:Minor>60</tt:Minor></tds:Version></tds:Service>
    <tds:Service><tds:Namespace>{NS_TRT}</tds:Namespace><tds:XAddr>{base}/media_service</tds:XAddr><tds:Version><tt:Major>2</tt:Major><tt:Minor>60</tt:Minor></tds:Version></tds:Service>
    <tds:Service><tds:Namespace>{NS_TEV}</tds:Namespace><tds:XAddr>{base}/events_service</tds:XAddr><tds:Version><tt:Major>2</tt:Major><tt:Minor>60</tt:Minor></tds:Version></tds:Service>
    <tds:Service><tds:Namespace>{NS_TAN}</tds:Namespace><tds:XAddr>{base}/analytics_service</tds:XAddr><tds:Version><tt:Major>2</tt:Major><tt:Minor>60</tt:Minor></tds:Version></tds:Service>
  </tds:GetServicesResponse></soap:Body>
</soap:Envelope>"""

        elif "GetDeviceInformation" in action:
            return f"""<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="{NS_SOAP}" xmlns:tds="{NS_TDS}">
  <soap:Body><tds:GetDeviceInformationResponse>
    <tds:Manufacturer>TestCam</tds:Manufacturer><tds:Model>ONVIF-Sniffer</tds:Model>
    <tds:FirmwareVersion>1.0</tds:FirmwareVersion><tds:SerialNumber>123456</tds:SerialNumber><tds:HardwareId>1.0</tds:HardwareId>
  </tds:GetDeviceInformationResponse></soap:Body>
</soap:Envelope>"""

        elif "GetProfiles" in action:
            return f"""<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="{NS_SOAP}" xmlns:trt="{NS_TRT}" xmlns:tt="{NS_TT}">
  <soap:Body><trt:GetProfilesResponse><trt:Profiles token="Profile_1" fixed="true">
    <tt:Name>MainStream</tt:Name>
    <tt:VideoSourceConfiguration token="VSC_1"><tt:Name>VSC</tt:Name><tt:UseCount>1</tt:UseCount><tt:SourceToken>VS_1</tt:SourceToken><tt:Bounds x="0" y="0" width="1920" height="1080"/></tt:VideoSourceConfiguration>
    <tt:VideoEncoderConfiguration token="VEC_1"><tt:Name>VEC</tt:Name><tt:UseCount>1</tt:UseCount><tt:Encoding>H264</tt:Encoding><tt:Resolution><tt:Width>1920</tt:Width><tt:Height>1080</tt:Height></tt:Resolution></tt:VideoEncoderConfiguration>
    <tt:VideoAnalyticsConfiguration token="VAC_1"><tt:Name>VAC</tt:Name><tt:UseCount>1</tt:UseCount></tt:VideoAnalyticsConfiguration>
    <tt:MetadataConfiguration token="MC_1"><tt:Name>MC</tt:Name><tt:UseCount>1</tt:UseCount></tt:MetadataConfiguration>
  </trt:Profiles></trt:GetProfilesResponse></soap:Body>
</soap:Envelope>"""

        elif "GetVideoSources" in action:
            return f"""<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="{NS_SOAP}" xmlns:trt="{NS_TRT}" xmlns:tt="{NS_TT}">
  <soap:Body><trt:GetVideoSourcesResponse><trt:VideoSources token="VS_1">
    <tt:Framerate>25</tt:Framerate>
    <tt:Resolution><tt:Width>1920</tt:Width><tt:Height>1080</tt:Height></tt:Resolution>
  </trt:VideoSources></trt:GetVideoSourcesResponse></soap:Body>
</soap:Envelope>"""

        elif "GetStreamUri" in action:
            return f"""<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="{NS_SOAP}" xmlns:trt="{NS_TRT}" xmlns:tt="{NS_TT}">
  <soap:Body><trt:GetStreamUriResponse><trt:MediaUri>
    <tt:Uri>rtsp://{PC_IP}:554/stream1</tt:Uri>
    <tt:InvalidAfterConnect>false</tt:InvalidAfterConnect><tt:InvalidAfterReboot>false</tt:InvalidAfterReboot><tt:Timeout>PT60S</tt:Timeout>
  </trt:MediaUri></trt:GetStreamUriResponse></soap:Body>
</soap:Envelope>"""

        elif "GetServiceCapabilities" in action:
            return f"""<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="{NS_SOAP}" xmlns:tev="{NS_TEV}">
  <soap:Body><tev:GetServiceCapabilitiesResponse>
    <tev:Capabilities WSSubscriptionPolicySupport="true" WSPullPointSupport="true"/>
  </tev:GetServiceCapabilitiesResponse></soap:Body>
</soap:Envelope>"""

        elif "CreatePullPointSubscription" in action:
            return f"""<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="{NS_SOAP}" xmlns:tev="{NS_TEV}" xmlns:wsa="{NS_WSA}" xmlns:wsnt="{NS_WSNT}">
  <soap:Body><tev:CreatePullPointSubscriptionResponse>
    <tev:SubscriptionReference><wsa:Address>{base}/subscription</wsa:Address></tev:SubscriptionReference>
    <wsnt:CurrentTime>{now_utc}</wsnt:CurrentTime>
    <wsnt:TerminationTime>2027-12-22T13:00:00Z</wsnt:TerminationTime>
  </tev:CreatePullPointSubscriptionResponse></soap:Body>
</soap:Envelope>"""

        elif "PullMessages" in action:
            topic, data_name, data_val, desc = TEST_EVENTS[event_index % len(TEST_EVENTS)]
            event_index += 1
            
            print(f"  --> [ОТПРАВКА ТРЕВОГИ В NVR]: {desc}")
            print(f"      Топик: {topic} | Данные: {data_name}={data_val}\n")

            return f"""<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:soap="{NS_SOAP}" xmlns:tev="{NS_TEV}" xmlns:wsnt="{NS_WSNT}" xmlns:tt="{NS_TT}" xmlns:tns1="{NS_TNS1}">
  <soap:Body>
    <tev:PullMessagesResponse>
      <tev:CurrentTime>{now_utc}</tev:CurrentTime>
      <tev:TerminationTime>2027-12-22T13:00:00Z</tev:TerminationTime>
      <wsnt:NotificationMessage>
        <wsnt:Topic Dialect="{NS_DIALECT}">{topic}</wsnt:Topic>
        <wsnt:Message>
          <tt:Message UtcTime="{now_utc}" PropertyOperation="Changed">
            <tt:Source>
              <tt:SimpleItem Name="VideoSourceConfigurationToken" Value="VSC_1"/>
              <tt:SimpleItem Name="VideoAnalyticsConfigurationToken" Value="VAC_1"/>
              <tt:SimpleItem Name="Rule" Value="TestRule"/>
            </tt:Source>
            <tt:Data>
              <tt:SimpleItem Name="{data_name}" Value="{data_val}"/>
            </tt:Data>
          </tt:Message>
        </wsnt:Message>
      </wsnt:NotificationMessage>
    </tev:PullMessagesResponse>
  </soap:Body>
</soap:Envelope>"""

        elif "Renew" in action:
            return f'<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="{NS_SOAP}" xmlns:wsnt="{NS_WSNT}"><soap:Body><wsnt:RenewResponse><wsnt:TerminationTime>2027-12-22T13:00:00Z</wsnt:TerminationTime><wsnt:CurrentTime>{now_utc}</wsnt:CurrentTime></wsnt:RenewResponse></soap:Body></soap:Envelope>'

        else:
            return f'<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="{NS_SOAP}"><soap:Body/></soap:Envelope>'

    def log_message(self, format, *args):
        pass

print(f"Генератор ONVIF-тревог запущен на {PC_IP}:{PORT}. Жду опросов от NVR...")
HTTPServer(('0.0.0.0', PORT), ONVIFSniffer).serve_forever()
