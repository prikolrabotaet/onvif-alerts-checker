import time
from datetime import datetime
from onvif import ONVIFCamera
from lxml import etree

# 1. Настройки подключения к камере
HOST_IP = '192.168.8.95'   # Укажите реальный IP вашей камеры
ONVIF_PORT = 80            # Укажите ONVIF-порт камеры
USER = 'admin'
PASSWORD = '1q2w3e4r5t'
LOG_FILE = 'onvif_alarms.log'

def write_log(text):
    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    line = f"[{timestamp}] {text}"
    print(line)
    with open(LOG_FILE, 'a', encoding='utf-8') as f:
        f.write(line + '\n')

def extract_event_info(msg):
    # Извлекаем топик напрямую из списка элементов Topic._value_1
    topic = "Unknown"
    if hasattr(msg, 'Topic') and getattr(msg.Topic, '_value_1', None):
        for item in msg.Topic._value_1:
            if isinstance(item, str) and item.strip():
                topic = item.strip()
                break
            elif isinstance(item, etree._Element) and item.text:
                topic = item.text.strip()
                break

    # Извлекаем все пары Name=Value из XML-дерева сообщения
    details = []
    raw_xml = ""
    if hasattr(msg, 'Message') and getattr(msg.Message, '_value_1', None) is not None:
        el = msg.Message._value_1
        if isinstance(el, etree._Element):
            # Собираем все теги SimpleItem (где лежат параметры вроде IsMotion=true, State=true, ObjectId и т.д.)
            for simple in el.xpath('.//*[local-name()="SimpleItem"]'):
                name = simple.attrib.get('Name', '')
                val = simple.attrib.get('Value', '')
                if name:
                    details.append(f"{name}={val}")
            
            # Если SimpleItem пуст (например, сложные метаданные лица), сохраняем сырой XML
            if not details:
                raw_xml = etree.tostring(el, encoding='unicode').strip()

    details_str = ", ".join(details) if details else (f"XML: {raw_xml}" if raw_xml else "нет доп. данных")
    return topic, details_str

def main():
    write_log(f"Подключаюсь к камере {HOST_IP}:{ONVIF_PORT}...")
    cam = ONVIFCamera(HOST_IP, ONVIF_PORT, USER, PASSWORD)
    
    events_service = cam.create_events_service()
    pullpoint = cam.create_pullpoint_service()
    write_log("Подписка PullPoint успешно создана. Ожидаю тревоги...")

    while True:
        try:
            response = pullpoint.PullMessages({'Timeout': 'PT10S', 'MessageLimit': 50})
            
            if hasattr(response, 'NotificationMessage') and response.NotificationMessage:
                for msg in response.NotificationMessage:
                    topic, details_str = extract_event_info(msg)
                    write_log(f"ТРЕВОГА | Топик: {topic} | Данные: {details_str}")

        except KeyboardInterrupt:
            write_log("Остановка логирования пользователем.")
            break
        except Exception as e:
            write_log(f"Переподключение подписки ({e})...")
            time.sleep(3)
            try:
                pullpoint = cam.create_pullpoint_service()
            except Exception as reconnect_err:
                write_log(f"Ошибка переподключения: {reconnect_err}")
                time.sleep(5)

if __name__ == '__main__':
    main()
