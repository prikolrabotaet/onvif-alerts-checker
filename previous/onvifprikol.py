from onvif import ONVIFCamera
from lxml import etree

# Укажите актуальные данные вашей камеры
HOST_IP = '192.168.8.225'
ONVIF_PORT = 80
USER = 'admin'
PASSWORD = 'admin'

cam = ONVIFCamera(HOST_IP, ONVIF_PORT, USER, PASSWORD)

# 1. Системная информация
devicemgmt = cam.create_devicemgmt_service()
print("=== 1. ИНФОРМАЦИЯ ОБ УСТРОЙСТВЕ ===")
print(devicemgmt.GetDeviceInformation())

# 2. Профили видео
media = cam.create_media_service()
profiles = media.GetProfiles()
print("\n=== 2. ВИДЕОПРОФИЛИ ===")
for p in profiles:
    enc = p.VideoEncoderConfiguration
    print(f"Профиль: {p.Name} (Token: {p.token}) | Кодек: {enc.Encoding} | "
          f"Разрешение: {enc.Resolution.Width}x{enc.Resolution.Height} | "
          f"FPS: {enc.RateControl.FrameRateLimit} | Битрейт: {enc.RateControl.BitrateLimit}")

# 3. ПОЛНЫЙ СПИСОК ВСЕХ ТРЕВОГ И СОБЫТИЙ (Events Service)
print("\n=== 3. ДОСТУПНЫЕ ТРЕВОГИ И СОБЫТИЯ (ONVIF Topics) ===")
try:
    events = cam.create_events_service()
    props = events.GetEventProperties()
    
    # Разбираем XML-дерево топиков (TopicSet), чтобы красиво вывести все пути событий
    topic_set = props.TopicSet._value_1 if hasattr(props.TopicSet, '_value_1') else []
    
    def parse_topics(elements, prefix=""):
        for el in elements:
            if isinstance(el, etree._Element):
                # Убираем пространство имён (namespace) из имени тега
                tag_name = etree.QName(el).localname
                current_path = f"{prefix}/{tag_name}" if prefix else tag_name
                
                # Если у тега стоит атрибут topic="true", значит это конечное событие
                if el.attrib.get('{http://oasis-open.org}topic') == 'true' or len(el) == 0:
                    print(f" • {current_path}")
                
                if len(el) > 0:
                    parse_topics(el, current_path)

    parse_topics(topic_set)
except Exception as e:
    print(f"Не удалось получить список событий: {e}")

# 4. ПОДДЕРЖИВАЕМАЯ ВИДЕОАНАЛИТИКА (Analytics Service)
print("\n=== 4. МОДУЛИ ВИДЕОАНАЛИТИКИ (Analytics) ===")
try:
    analytics = cam.create_analytics_service()
    # Берём AnalyticsConfigurationToken из первого видеопрофиля, если он есть
    if hasattr(profiles[0], 'VideoAnalyticsConfiguration') and profiles[0].VideoAnalyticsConfiguration:
        vac_token = profiles[0].VideoAnalyticsConfiguration.token
        modules = analytics.GetSupportedAnalyticsModules({'ConfigurationToken': vac_token})
        print(modules)
    else:
        print("В первом видеопрофиле не привязана конфигурация аналитики.")
except Exception as e:
    print(f"Сервис аналитики недоступен или не поддерживается: {e}")
