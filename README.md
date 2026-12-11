# Hospion — Hastane Personel ve Çalışan Takip Sistemi

Flask ve SQLite tabanlı web uygulaması.

## Özellikler
- Yönetici / İK ve Personel rol görünümü
- Birim bazlı personel takibi, konum/uygunluk güncelleme ve "En Yakın Müsait" sıralama
- Nöbet planlama, vardiya değişim talepleri ve izin onay akışı
- Eğitim ve sertifika takibi
- Kart giriş-çıkış kayıtları, mesai hesabı ve tarayıcı kamerası ile kare doğrulama
- Personele hasta geliş / randevu saati için WhatsApp (`wa.me`) bildirim kaydı ve yönlendirmesi
- Personel, nöbet ve hareket kayıtları için CSV dışa aktarma

hastane_personel_takip/
├── app.py
├── hastane_takip.db
└── templates/
    └── index.html
