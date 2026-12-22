# Google Keep MCP — Pure PHP

A **pure PHP** MCP server that exposes Google Keep as a [Streamable HTTP MCP](https://modelcontextprotocol.io/specification/2024-11-05) endpoint (protocol `2024-11-05`), letting any MCP client — such as [Claude.ai](https://claude.ai) — read and write Google Keep notes with no Python or other runtime required.

```
Claude.ai  ──HTTP──▶  public/index.php  ──HTTP──▶  Google Keep API
```

## Requirements

| Requirement | Notes |
|---|---|
| PHP 7.4+ | cURL extension must be enabled |
| Apache + `mod_rewrite` | Nginx works too — see [Nginx config](#nginx) |
| Google Cloud project | OAuth2 credentials — see [Setup](#setup) |

## Project structure

```
/                       ← project root (keep outside DocumentRoot)
├── config.php          ← your credentials (never expose via web)
├── config.php.example  ← template
├── keep-mcp.php        ← Keep API + all MCP tools
├── debug.log           ← created when DEBUG_MODE = true
└── public/             ← DocumentRoot points here
    ├── index.php       ← HTTP entry point
    ├── setup.php       ← one-time OAuth2 setup (delete after use)
    └── .htaccess
```

**`DocumentRoot` must point to `public/`**, not to the project root. This ensures that `config.php`, `keep-mcp.php`, and `debug.log` are never accessible via HTTP.

## Installation

### 1. Deploy the files

```bash
git clone https://github.com/stevan-majstorovic/google-keep-mcp.git /var/www/keep-mcp
```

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

## Setup

### Option A — Setup page (recommended)

Open `https://your-domain.com/setup.php` in a browser. It walks you through creating a Google Cloud OAuth2 app and runs the authorization flow automatically.

**Before you start, you need a Google Cloud project with OAuth2 credentials:**

1. Go to [console.cloud.google.com](https://console.cloud.google.com) and create a new project.
2. **APIs & Services → OAuth consent screen** — User type: External, fill in App name and your email. On the last screen click **Publish App** (no verification needed — this prevents refresh tokens from expiring in 7 days).
3. **APIs & Services → Credentials → + Create Credentials → OAuth client ID** — Application type: **Web application**. Under *Authorized redirect URIs* add `https://your-domain.com/setup.php`. Click **Create** and copy the Client ID and Client Secret.
4. Open `https://your-domain.com/setup.php`, enter your email, Client ID and Client Secret, then click **Authorize with Google**.
5. The page writes `config.php` automatically and shows the MCP URL to paste into Claude.ai.

**Delete `setup.php` after use** — it accepts OAuth credentials and must not remain publicly accessible.

### Option B — Manual setup

1. Complete steps 1–3 above to get a Client ID and Client Secret.
2. Run the authorization flow manually using `curl` or any OAuth2 tool to exchange an authorization code for a refresh token (scope: `https://www.googleapis.com/auth/memento https://www.googleapis.com/auth/reminders`).
3. Copy `config.php.example` to `config.php` and fill in all values.

## Configuration

```php
define('GOOGLE_EMAIL',         'your@gmail.com');
define('GOOGLE_CLIENT_ID',     '123456789-abc.apps.googleusercontent.com');
define('GOOGLE_CLIENT_SECRET', 'GOCSPX-...');
define('GOOGLE_REFRESH_TOKEN', '1//...');
define('SECRET_TOKEN',         'your-secret-token');
define('DEBUG_MODE',           false);
```

Generate a secret token:
```bash
php -r "echo bin2hex(random_bytes(32));"
```

When `DEBUG_MODE` is `true`, every request and response is written to `debug.log` in the project root. The web server user (e.g. `www-data`) needs write permission on the project root directory.

## Connecting to Claude.ai

1. Go to **Claude.ai → Settings → Integrations → Add MCP server**
2. Set the URL to `https://mcp.example.com/?token=<your SECRET_TOKEN>`

(The setup page generates this URL for you automatically.)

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
- Delete `setup.php` after completing the initial setup.
- The Google Keep API used by this project is unofficial (reverse-engineered). It may change without notice.

## How it works

Each HTTP POST spawns no external processes. The PHP handler:

1. Exchanges the stored refresh token for a short-lived access token via `oauth2.googleapis.com/token`.
2. Fetches all notes and labels via a full sync to `googleapis.com/notes/v1/changes`.
3. Applies the requested operation (find, create, update, delete, etc.) locally.
4. For write operations, sends the modified nodes back via a second sync call.
5. Returns the JSON-RPC response.

## License

MIT
