# Google Keep MCP — Pure PHP

A **pure PHP** MCP server that exposes Google Keep as a [Streamable HTTP MCP](https://modelcontextprotocol.io/specification/2024-11-05) endpoint (protocol `2024-11-05`), letting any MCP client — such as [Claude.ai](https://claude.ai) — read and write Google Keep notes with no Python or other runtime required.

```
Claude.ai  ──HTTP──▶  public/index.php  ──HTTP──▶  Google Keep API
```

> **Based on [`gkeepapi`](https://github.com/kiwiz/gkeepapi)** — this project is a PHP port of the authentication and sync protocol originally implemented in the [`gkeepapi`](https://github.com/kiwiz/gkeepapi) Python library and exposed as MCP tools by the [`keep-mcp`](https://pypi.org/project/keep-mcp/) Python package. No Python is needed at runtime.

## Requirements

| Requirement | Notes |
|---|---|
| PHP 7.4+ | cURL extension must be enabled |
| Apache + `mod_rewrite` | Nginx works too — see [Nginx config](#nginx) |
| Google Master Token | See [Getting the token](#getting-the-google-master-token) |

## Project structure

```
/                       ← project root (keep outside DocumentRoot)
├── config.php          ← your credentials (never expose via web)
├── config.php.example  ← template
├── keep-mcp.php        ← Keep API + all MCP tools
├── debug.log           ← created when DEBUG_MODE = true
└── public/             ← DocumentRoot points here
    ├── index.php       ← HTTP entry point
    └── .htaccess
```

**`DocumentRoot` must point to `public/`**, not to the project root. This ensures that `config.php`, `keep-mcp.php`, and `debug.log` are never accessible via HTTP.

## Installation

### 1. Deploy the files

```bash
git clone https://github.com/stevan-majstorovic/google-keep-mcp.git /var/www/keep-mcp
cp /var/www/keep-mcp/config.php.example /var/www/keep-mcp/config.php
```

Edit `config.php` with your credentials (see [Configuration](#configuration)).

### 2. Apache virtual host

```apache
<VirtualHost *:443>
    ServerName mcp.example.com
    DocumentRoot /var/www/keep-mcp/public

    <Directory /var/www/keep-mcp/public>
        AllowOverride All
        Require all granted
    </Directory>

    # TLS config …
</VirtualHost>
```

### Nginx

```nginx
server {
    server_name mcp.example.com;
    root /var/www/keep-mcp/public;
    index index.php;

    location / {
        try_files $uri /index.php?$query_string;
    }

    location ~ \.php$ {
        fastcgi_pass unix:/run/php/php8.2-fpm.sock;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
    }
}
```

## Configuration

```php
define('GOOGLE_EMAIL',        'your@gmail.com');
define('GOOGLE_MASTER_TOKEN', 'aas_et/...');
define('SECRET_TOKEN',        'your-secret-token');
define('DEBUG_MODE',          false);
```

Generate a secret token:
```bash
php -r "echo bin2hex(random_bytes(32));"
```

When `DEBUG_MODE` is `true`, every request and response is written to `debug.log` in the project root. The web server user (e.g. `www-data`) needs write permission on the project root directory.

## Getting the Google Master Token

Authentication uses a **Master Token** — a long-lived credential that identifies your Google account to the Keep API without requiring your password on the server.

### Option A — Setup page (recommended)

Open `https://your-domain.com/setup.php` in a browser. Enter your Google email and an [App Password](https://myaccount.google.com/apppasswords) — the page will:

- call Google's auth API and obtain the master token
- generate a random `SECRET_TOKEN`
- write `config.php` automatically
- show the final **MCP URL** to paste into Claude.ai

**Delete `setup.php` from the server after use** — it accepts credentials and should not remain publicly accessible.

### Option B — Python one-liner

Run this **once** on any machine (Python does not need to be installed on the server):

```bash
pip install gpsoauth
python3 - <<'EOF'
import gpsoauth, getpass
email    = input("Google email: ")
password = getpass.getpass("App password: ")
res = gpsoauth.perform_master_login(email, password, "0000000000000000")
print(res.get("Token", res))
EOF
```

Paste the printed token into `config.php` as `GOOGLE_MASTER_TOKEN`.

> **Use a [Google App Password](https://myaccount.google.com/apppasswords)** (requires 2FA) for both options, not your regular account password. The token starts with `aas_et/`.

## Connecting to Claude.ai

1. Go to **Claude.ai → Settings → Integrations → Add MCP server**
2. Set the URL to `https://mcp.example.com/`
3. Set the Authorization header to `Bearer <your SECRET_TOKEN>`

## Available tools

| Tool | Description |
|---|---|
| `find` | Search notes by text, label, color, pin/archive/trash state |
| `get_note` | Get a note by ID |
| `create_note` | Create a note with title and text |
| `create_list` | Create a checklist note |
| `add_list_item` | Add an item to a checklist |
| `update_list_item` | Update checklist item text / checked state |
| `delete_list_item` | Delete a checklist item |
| `update_note` | Update title and/or text |
| `set_note_color` | Set color (DEFAULT, RED, ORANGE, YELLOW, GREEN, TEAL, BLUE, CERULEAN, PURPLE, PINK, BROWN, GRAY) |
| `pin_note` | Pin or unpin |
| `archive_note` | Archive or unarchive |
| `trash_note` | Move to trash |
| `restore_note` | Restore from trash |
| `delete_note` | Permanently delete |
| `list_labels` | List all labels |
| `create_label` | Create a label |
| `delete_label` | Delete a label |
| `add_label_to_note` | Add a label to a note |
| `remove_label_from_note` | Remove a label from a note |
| `list_note_collaborators` | List collaborator emails |
| `add_note_collaborator` | Add a collaborator |
| `remove_note_collaborator` | Remove a collaborator |

## Debugging

Enable `DEBUG_MODE` in `config.php`, then:

```bash
tail -f /var/www/keep-mcp/debug.log
```

## Security notes

- Keep `DocumentRoot` pointing to `public/` — `config.php`, `keep-mcp.php`, and `debug.log` must never be web-accessible.
- Always run behind HTTPS.
- `SECRET_TOKEN` is the only authentication layer between the internet and your Google Keep data. Use a strong, randomly generated value.
- The Google Keep API used by this project is unofficial (reverse-engineered). It may change without notice.

## How it works

Each HTTP POST spawns no external processes. The PHP handler:

1. Authenticates to Google using the Master Token via `android.clients.google.com/auth` (pretending to be the Keep Android app) to obtain a short-lived OAuth token.
2. Fetches all notes and labels via a full sync to `googleapis.com/notes/v1/changes`.
3. Applies the requested operation (find, create, update, delete, etc.) locally.
4. For write operations, sends the modified nodes back via a second sync call.
5. Returns the JSON-RPC response.

## License

MIT
