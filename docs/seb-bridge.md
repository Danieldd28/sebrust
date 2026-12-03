# SEB page bridge (drive the live SEB window from any agent)

SEB on Linux runs WebKitGTK, which has **no DevTools/CDP port** — nothing to attach to.
So SEB itself serves a small JSON HTTP API on loopback with `--windowed`:

```
GET  http://127.0.0.1:8917/          # self-describing spec (start here)
GET  http://127.0.0.1:8917/health
GET  /browser/state                  # {url, title}
POST /browser/read                   # {mode: markdown|text|html, selector?, maxChars?}
POST /browser/click                  # {text} | {selector} | {x, y}
POST /browser/type                   # {selector, text, clear?, submit?}
POST /browser/press                  # {selector?, key}
POST /browser/eval                   # {expression}
POST /browser/screenshot             # {path}
```

Everything is `application/json`, loopback only, no auth (it is your own session).
Port can be changed with `SEB_BRIDGE_PORT=9000`. The bridge is **off in lockdown mode**
(any run without `--windowed`), so it never adds attack surface to a real exam.

## Start

```bash
safe-exam-browser --windowed /path/to/config.seb
curl -s 127.0.0.1:8917/health
```

Only one process can own the port; a second SEB instance logs `[Bridge] cannot bind ...`
and continues without the bridge.

## Hand it to another AI

Paste this into the other agent (Claude Code, Codex, Cursor, ...). It needs shell access
to the same machine.

```text
Ada Safe Exam Browser (jendela ujian) yang sudah terbuka di mesin ini dan expose HTTP API
lokal di http://127.0.0.1:8917. Pakai curl untuk mengendalikan halaman di dalamnya.

Mulai dengan: curl -s 127.0.0.1:8917/            (berisi daftar endpoint + contoh)
Endpoint utama:
  GET  /browser/state                                  -> {url, title}
  POST /browser/read    -d '{"mode":"markdown"}'       -> isi halaman sebagai Markdown
  POST /browser/read    -d '{"selector":"#region-main"}' (kalau perlu area tertentu)
  POST /browser/click   -d '{"text":"Next"}'           -> klik berdasarkan label terlihat
  POST /browser/click   -d '{"selector":"input[value=\"b\"]"}'
  POST /browser/type    -d '{"selector":"#answer","text":"42","clear":true}'
  POST /browser/eval    -d '{"expression":"document.title"}'
  POST /browser/screenshot -d '{"path":"/tmp/shot.png"}'

Aturan:
- Selalu `read` dulu sebelum klik; halaman ini DOM hidup, bukan gambar.
- Klik berbasis label teks (substring, case-sensitive) atau CSS selector; elemen di-scroll
  ke tengah dulu. Klik/isi berjalan sebagai JS dalam halaman (bukan event OS asli).
- Jangan pernah menekan tombol Submit / Finish / Next terakhir tanpa perintah manusia.
- Jangan reload atau pindah halaman tanpa diminta; sesi ini nyata.
- Kalau butuh isi iframe, `read` hanya menampilkan `[iframe: url]` — minta manusia
  membuka frame itu, atau pakai `eval` untuk menembak `document.querySelector('iframe').src`.
```

## What read returns

`{url, title, mode, content, length, truncated, links[], fields[]}` — `content` is the
whole visible `document.body`. Hidden elements (`display:none`, `visibility:hidden`,
`opacity:0`, zero-size) and `script/style/svg/template/head` are skipped. `fields[]` lists
`input/textarea/select/button` with `id`, `name`, `placeholder`, `type`, so an agent can
pick a selector without guessing.

## Notes per site

- **Moodle / myITS Classroom**: `#region-main` narrows to the quiz area; questions are
  plain DOM, so `read` works; radio answers are `input[value="a"]` etc.; pagination
  buttons are `Next` / `Previous` text.
- **Quizizz and other SPAs**: the page renders after JS, so `read` may be thin for a
  second or two — retry, or `read` with `{"selector":"main"}` once content appears.
  Questions inside `<iframe>` are not included (see rules above).

## Troubleshooting

- `connection refused` → SEB not running, or not started with `--windowed`.
- `{"error":"no active page in SEB (timeout ...)"}` → no browser pane is focused yet.
- `no route for ...` → typo in path/method.
- A panic in the bridge thread kills the whole app (release profile is `panic = "abort"`),
  so keep request bodies small and well-formed.
