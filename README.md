# 🔐 gitleaks-lite

Bir kod tabanında yaygın API key, token ve secret desenlerini tarayan
hafif, bağımlılıksız araç. Commit etmeden önce yanlışlıkla sızdırılmış
kimlik bilgilerini yakalamak için pre-commit hook olarak veya manuel
tarama için kullanılabilir.

> ⚠️ **Önemli sınırlama:** Bu araç **desen eşleştirmeye (regex)**
> dayanır. [gitleaks](https://github.com/gitleaks/gitleaks) veya
> [trufflehog](https://github.com/trufflesecurity/trufflehog) gibi
> olgun, entropi-analizi de yapan araçların yerini almaz — onlara hafif
> bir tamamlayıcı veya hızlı bir ilk kontrol olarak düşünülmelidir.

## Özellikler

- 🔍 14+ yaygın secret deseni: AWS, GitHub, Slack, OpenAI, Anthropic,
  Google API anahtarları, private key'ler, JWT token'lar, veritabanı
  bağlantı dizeleri ve genel `password=`/`secret=` atamaları
- 🙈 Bulunan secret'leri kısmen gizleyerek (redact) gösterme — terminal
  çıktısında veya CI loglarında tam secret görünmez
- 🎯 Placeholder/örnek değerleri otomatik eleme (`your_api_key_here`,
  `xxxxx`, `<your-key>` gibi)
- 📁 `node_modules`, `.git`, `vendor` gibi gürültü klasörlerini varsayılan
  olarak atlama
- 🖼️ İkili dosyaları (resim, video, vb.) atlama
- 🔄 JSON çıktı desteği
- ✅ Pre-commit hook olarak kullanılabilir (sızıntı bulunca exit code 1)

## Kurulum

```bash
go build -o gitleaks-lite .
```

## Kullanım

```bash
# Mevcut klasörü tara
gitleaks-lite .

# Belirli bir klasörü tara
gitleaks-lite ./proje

# Ek klasörleri hariç tut
gitleaks-lite ./proje --exclude tests,fixtures

# JSON çıktısı
gitleaks-lite ./proje --json
```

| Parametre | Açıklama |
|---|---|
| `--exclude` | Hariç tutulacak ek klasör/dosya adları (virgülle ayrılmış) |
| `--json` | JSON formatında çıktı |

Varsayılan olarak hariç tutulan klasörler: `.git`, `node_modules`,
`vendor`, `dist`, `build`, `.venv`, `venv`, `__pycache__`

## Git pre-commit hook olarak kullanma

`.git/hooks/pre-commit` dosyasına ekleyin:

```bash
#!/bin/sh
gitleaks-lite . || {
  echo "Commit durduruldu: potansiyel secret tespit edildi."
  exit 1
}
```

## Örnek çıktı

```
🔍 gitleaks-lite
Taranan dosya sayısı: 47

⚠ 1 potansiyel sızıntı bulundu:

  [GitHub Personal Access Token]
    Dosya: src/config.py:12
    Eşleşme: ghp_UM******************************VYZK

Not: Bu desen tabanlı bir taramadır, yanlış pozitif/negatif verebilir.
Gerçek bir secret bulduysanız, hemen iptal edip (revoke) yenisini oluşturun.
```

## Tespit edilen secret türleri

| Tür | Örnek desen |
|---|---|
| AWS Access Key | `AKIA...` |
| GitHub Token (PAT/OAuth/App) | `ghp_...`, `gho_...`, `ghu_...` |
| Slack Token / Webhook | `xoxb-...`, `hooks.slack.com/...` |
| Anthropic API Key | `sk-ant-...` |
| OpenAI API Key | `sk-...` |
| Google API Key | `AIza...` |
| Private Key Header | `-----BEGIN PRIVATE KEY-----` |
| JWT Token | `eyJ...eyJ...` |
| Genel password/secret ataması | `password = "..."` |
| Veritabanı bağlantı dizesi (gömülü şifre) | `postgres://user:pass@...` |

## Gerçek bir secret bulursanız

1. **Hemen iptal edin (revoke)** — secret'i değiştirmek yetmez, geçmiş
   commit'lerde kalır
2. Yeni bir secret oluşturun
3. Git geçmişinden tamamen temizlemek için `git filter-repo` veya BFG
   Repo-Cleaner gibi araçlar kullanın (sadece son commit'i düzeltmek
   yeterli değildir)

## Lisans

MIT


---

> Made in [discord.gg/codeshare](https://discord.gg/codeshare) · [astra-dev.com.tr](https://astra-dev.com.tr)
