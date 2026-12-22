# Koleksiyon Defteri

Koleksiyon Defteri, kullanıcının kendi küçük arşivini tuttuğu TypeScript ve React uygulamasıdır. Plak, seramik, kitap, bitki ve başka kişisel koleksiyonlara parça, üretici ve kısa hikâye notları eklenebilir.

## Çalıştırma

Gerekenler: Node.js 20+ ve passkey destekleyen güncel bir tarayıcı. Geliştirmede PostgreSQL kurulumu şart değil; uygulama veriyi `.pglite/` içinde kalıcı olarak saklayan gömülü PostgreSQL ile açılır. Üretimde `DATABASE_URL` ile PostgreSQL 14+ bağlayın. Geliştirme sırasında siteyi `localhost` üzerinden açın; WebAuthn üretimde HTTPS ister.

1. `.env.example` dosyasını `.env` adıyla kopyalayın. Yerel geliştirmede `DATABASE_URL` satırını boş bırakın. Üretimde veritabanı bağlantısını ve `TOTP_ENCRYPTION_KEY` değerini ayarlayın. Anahtar için örnek: `openssl rand -base64 32`.
2. `npm install` ve `npm run dev` komutlarını çalıştırın.
3. Uygulamayı `http://localhost:5185` adresinde açın.

## Güvenlik tasarımı

- Parola tutulmaz. WebAuthn challenge, origin ve RP ID doğrulaması `@simplewebauthn/server` ile yapılır; hesap, challenge, oturum, ikinci faktör ve kurtarma politikası uygulamaya aittir.
- Passkey challenge’ları beş dakika geçerlidir ve kullanıldığında silinir. Challenge’lar PostgreSQL’de saklanır.
- Oturum çerezi `HttpOnly`, `SameSite=Strict` ve üretimde `Secure` niteliklerini taşır. Rastgele oturum anahtarının yalnızca SHA-256 özeti veritabanında saklanır. Oturum kapatılırken sunucu kaydı iptal edilir; her API çağrısı iptal durumunu kontrol eder.
- Hassas işlemler için passkey yeniden doğrulaması beş dakikalık kısa bir yetki verir.
- İki adımlı doğrulama TOTP kullanır. TOTP tohumu AES-256-GCM ile şifrelenir; 32 baytlık `TOTP_ENCRYPTION_KEY` gerekir.
- Kurtarma kodları tek kullanımlık ve hash’lenmiş saklanır. Kurtarma sırasında diğer oturumlar iptal edilir. Kurtarma kodlarını uygulama dışında güvenli bir yerde saklayın.
- API’de giriş, kayıt, TOTP ve kurtarma istekleri için süreç başına deneme sınırları uygulanır. Gerçek dağıtımda bunu paylaşılan depolu rate-limit çözümüyle tamamlayın; ayrıca HTTPS, gizli anahtar yönetimi, yedekleme ve izleme kurun. `.env` dosyasını Git’e eklemeyin.
- Yerel geliştirme veritabanı `.pglite/` klasöründe tutulur; PostgreSQL uyumlu gömülü motordur. Gerçek PostgreSQL bağlantısı `DATABASE_URL` ayarlanırsa kullanılır.

## API özeti

`POST /api/auth/register/options`, `POST /api/auth/register/verify`, `POST /api/auth/login/options`, `POST /api/auth/login/verify`, `POST /api/auth/totp/verify`, `POST /api/auth/step-up/options`, `POST /api/auth/step-up/verify`, `GET /api/sessions`, `DELETE /api/sessions/:tokenHash`, `POST /api/security/passkeys/options`, `DELETE /api/security/passkeys/:id`, `POST /api/security/totp/setup`, `POST /api/security/totp/enable`, `POST /api/security/totp/disable`, `POST /api/security/recovery-codes`, `POST /api/auth/recover`, `GET/POST/PATCH/DELETE /api/collections`, `GET /api/export`.

## Geliştirme sınırı

Bu, ders projesi için çalışan bir başlangıç uygulamasıdır. İstek sıklığı sınırlama, e-posta doğrulaması, audit log ve tam otomatik testler dağıtım öncesi tamamlanmalıdır. Kullanıcı e-postası hesap adı olarak kullanılır; e-posta gönderimi bu kapsamda yoktur.
