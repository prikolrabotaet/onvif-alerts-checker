from onvif import ONVIFCamera

# Укажите данные вашей камеры
HOST_IP = '192.168.8.16'
ONVIF_PORT = 80  # Обычно 80 (совпадает с HTTP-портом веб-интерфейса)
USER = 'admin'
PASSWORD = '1q2w3e4r5t'

cam = ONVIFCamera(HOST_IP, ONVIF_PORT, USER, PASSWORD)

# 1. Системная информация (модель, прошивка, серийный номер)
devicemgmt = cam.create_devicemgmt_service()
print("=== 1. ИНФОРМАЦИЯ ОБ УСТРОЙСТВЕ ===")
print(devicemgmt.GetDeviceInformation())

# 2. Сетевые интерфейсы
print("\n=== 2. СЕТЬ ===")
print(devicemgmt.GetNetworkInterfaces())

# 3. Профили видео и параметры кодирования (разрешение, FPS, битрейт)
media = cam.create_media_service()
profiles = media.GetProfiles()
print("\n=== 3. ВИДЕОПРОФИЛИ ===")
for p in profiles:
    print(f"Профиль: {p.Name} | Кодек: {p.VideoEncoderConfiguration.Encoding} | "
          f"Разрешение: {p.VideoEncoderConfiguration.Resolution.Width}x{p.VideoEncoderConfiguration.Resolution.Height} | "
          f"FPS: {p.VideoEncoderConfiguration.RateControl.FrameRateLimit} | "
          f"Битрейт: {p.VideoEncoderConfiguration.RateControl.BitrateLimit}")

# 4. Настройки изображения (яркость, контраст, насыщенность, WDR, BLC)
imaging = cam.create_imaging_service()
video_source_token = profiles[0].VideoSourceConfiguration.SourceToken
print("\n=== 4. ПАРАМЕТРЫ ИЗОБРАЖЕНИЯ ===")
print(imaging.GetImagingSettings({'VideoSourceToken': video_source_token}))