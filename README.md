# rs-net-radar

[![Rust](https://img.shields.io/badge/Dil-%25100_Saf_Rust_(2024)-orange?logo=rust)](https://www.rust-lang.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows_10%2F11_x64-0078D6?logo=windows)](https://github.com/herkunftrlx/rs-net-radar)
[![Dependencies](https://img.shields.io/badge/Bağımlılık-2_Crate_(ratatui%2C_windows)-blueviolet)](Cargo.toml)
[![License: MIT](https://img.shields.io/badge/Lisans-MIT-blue.svg)](LICENSE)

> **English overview:** Portable pure-Rust Windows per-process network connections TUI and snapshot CLI (`net-radar --once`). Uses Win32 IP Helper (`GetExtendedTcpTable` / `GetExtendedUdpTable` for IPv4 & IPv6), non-blocking reverse DNS (`GetNameInfoW`), and optional Administrator-only ETW (`Microsoft-Windows-Kernel-Network`) per-process bandwidth telemetry. Built with `ratatui 0.30` and `windows 0.62.2` only.

Windows üzerinde çalışan işlemlerin aktif TCP/UDP (IPv4 ve IPv6) bağlantılarını, çözümlenmiş alan adlarını ve (Yönetici olarak çalıştırıldığında) ETW üzerinden işlem bazlı anlık gönderme/alma hızlarını gösteren saf Rust taşınabilir **TUI + CLI** aracı.

---

## Özellikler

- **IPv4 + IPv6 Bağlantı Tablosu:** `GetExtendedTcpTable` (`TCP_TABLE_OWNER_PID_ALL`) ve `GetExtendedUdpTable` (`UDP_TABLE_OWNER_PID`) ile anlık soket listesi ve önbellekli işlem adı çözümleme (`System` = PID 4, `Idle` = PID 0, erişim reddedilirse `?`).
- **Bloklamayan Ters DNS (*Reverse DNS*):** Ayrı işçi iş parçacığında `GetNameInfoW` ve önbellek ile çalışır; TUI akıcılığını etkilemez (`r` ile açılıp kapatılabilir).
- **ETW Bant Genişliği Ölçümü (Yönetici):** `Microsoft-Windows-Kernel-Network` (`{7DD42A49-5329-4832-8DFD-43D979153A88}`) gerçek zamanlı oturumu (`net-radar-etw`) ile TCP/UDP v4/v6 (Olay ID: 10/11/26/27/42/43/58/59) bayt hızları hesaplanır; başlangıçta ve çıkışta eski/aktif oturum temizlenir. Yönetici yetkisi yoksa hız sütunlarında `—` ve üst başlıkta yönlendirme notu görünür.
- **Etkileşimli TUI (`1 sn` yenileme):** `Proto`, `Local`, `Remote`, `State`, `PID`, `Process`, `↑/s`, `↓/s` sütunları ve tam ekran çıkışında güvenli terminal geri yükleme.
- **Betik Dostu `--once` Modu:** Düz metin tablosu basıp çıkar.

---

## Kullanım ve Kısayollar

```text
net-radar          Etkileşimli TUI modunu açar
net-radar --once   Tek seferlik düz metin bağlantı tablosu basar
net-radar help     Kullanım özetini gösterir
```

### TUI Klavye Kısayolları

| Tuş | İşlev |
| :--- | :--- |
| `q` / `Esc` / `Ctrl+C` | Çıkış (ETW oturumunu ve terminali temizleyerek) |
| `s` | Sıralama değiştir (`Process` → `State` → `Rate ↓`) |
| `f` | Yerel geri döngü (*loopback*) ve `LISTEN` satırlarını gizle/göster |
| `r` | Ters DNS çözümlemeyi aç/kapat |
| `/` | İşlem adı filtre girişini aç (`Enter` uygula, `Esc` iptal/kapat) |
| `↑` / `↓` / `PgUp` / `PgDn` | Tabloda kaydır |

---

## Mimari Özeti

```text
CLI / TUI (src/main.rs, src/tui.rs) — ratatui 0.30 (ratatui::crossterm)
   ├── Saf Çekirdek (src/lib.rs): decode_port, decode_ipv4, tcp_state_name,
   │                              RateMeter, human_rate, filter/sort, parse_etw_packet
   ├── Ağ & DNS (src/net.rs): GetExtendedTcpTable/UdpTable, ProcessHandle,
   │                          WsaGuard + arka plan GetNameInfoW işçi iş parçacığı
   └── ETW (src/etw.rs): token elevation kontrolü, net-radar-etw oturumu,
                         ProcessTrace iş parçacığı (Yönetici yoksa zarif geri düşüş)
```

---

## Sınırlamalar ve Manuel Kontroller

- **Yönetici Yetkisi (Bant Genişliği):** ETW `Microsoft-Windows-Kernel-Network` gerçek zamanlı izleme oturumu açmak için Yönetici yetkisi gerekir; standart kullanıcı modunda bağlantı tablosu çalışır ancak `↑/s` ve `↓/s` sütunları `—` gösterir.
- **Süreç Bazlı Hız:** ETW olayları işlem (PID) bazlı toplanır; aynı PID'ye ait birden fazla bağlantı varsa işlem toplam hızını paylaşır.
- **Kısa Ömürlü `--once` Modu:** `--once` anlık görüntü aldığından ETW bant genişliği sütunları `—` olarak gösterilir (canlı hız için TUI modunu Yönetici olarak açın).
- **Manuel Kontrol:** Etkileşimli TUI düzeni, filtreleme, sıralama ve Yönetici modunda canlı ETW hızları gerçek bir terminalde manuel olarak doğrulanmalıdır.

---

## Derleme ve Doğrulama

Gereksinimler: [Rust & Cargo](https://rustup.rs/) ve Windows 10 / 11 x64.

```powershell
git clone https://github.com/herkunftrlx/rs-net-radar.git
cd rs-net-radar
cargo test --locked
cargo clippy --all-targets --locked -- -D warnings
cargo build --release --locked
```

Yayınlanan ikililer GitHub Actions (`windows-latest`) üzerinde derlenir ve `actions/attest-build-provenance` ile imzalanır:

```powershell
Get-FileHash .\net-radar.exe -Algorithm SHA256
gh attestation verify .\net-radar.exe --repo herkunftrlx/rs-net-radar
```

---

## Lisans

Bu proje [MIT Lisansı](LICENSE) ile lisanslanmıştır.
