<?php
/**
 * Google Keep MCP — One-Time Setup (OAuth2)
 *
 * Guides you through Google Cloud Console setup and runs the OAuth2
 * authorization flow to obtain a refresh token for config.php.
 *
 * !! DELETE THIS FILE after setup is complete !!
 */

session_start();

define('OAUTH_SCOPES', 'https://www.googleapis.com/auth/memento https://www.googleapis.com/auth/reminders');

$scheme       = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
$host         = $_SERVER['HTTP_HOST'];
$redirect_uri = $scheme . '://' . $host . $_SERVER['SCRIPT_NAME'];

$error  = null;
$result = null;
$step   = 'form';

// ─── Step 3: OAuth callback ────────────────────────────────────────────────

if (isset($_GET['code'])) {
    $step = 'callback';

    if (empty($_GET['state']) || $_GET['state'] !== ($_SESSION['oauth_state'] ?? '')) {
        $error = 'Invalid state — possible CSRF. Please start over.';
    } elseif (empty($_SESSION['client_id']) || empty($_SESSION['client_secret'])) {
        $error = 'Session expired. Please start over.';
    } else {
        $data = http_build_query([
            'code'          => $_GET['code'],
            'client_id'     => $_SESSION['client_id'],
            'client_secret' => $_SESSION['client_secret'],
            'redirect_uri'  => $redirect_uri,
            'grant_type'    => 'authorization_code',
        ]);

        $ch = curl_init('https://oauth2.googleapis.com/token');
        curl_setopt_array($ch, [
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => $data,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HTTPHEADER     => ['Content-Type: application/x-www-form-urlencoded'],
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_TIMEOUT        => 15,
        ]);
        $resp = curl_exec($ch);
        curl_close($ch);

        $tokens = json_decode($resp, true);

        if (empty($tokens['refresh_token'])) {
            $detail = isset($tokens['error']) ? $tokens['error'] . ': ' . ($tokens['error_description'] ?? '') : $resp;
            $error  = 'Token exchange failed — ' . htmlspecialchars($detail)
                    . "\n\nMake sure you clicked \"Allow\" on the Google consent screen and that the redirect URI is registered correctly.";
        } else {
            $email         = $_SESSION['email'];
            $client_id     = $_SESSION['client_id'];
            $client_secret = $_SESSION['client_secret'];
            $refresh_token = $tokens['refresh_token'];
            $secret_token  = bin2hex(random_bytes(32));

            $config_php = "<?php\n"
                . "define('GOOGLE_EMAIL',         " . var_export($email, true) . ");\n"
                . "define('GOOGLE_CLIENT_ID',     " . var_export($client_id, true) . ");\n"
                . "define('GOOGLE_CLIENT_SECRET', " . var_export($client_secret, true) . ");\n"
                . "define('GOOGLE_REFRESH_TOKEN', " . var_export($refresh_token, true) . ");\n"
                . "define('SECRET_TOKEN',         " . var_export($secret_token, true) . ");\n"
                . "define('DEBUG_MODE',           false);\n";

            $wrote_config = (@file_put_contents(__DIR__ . '/../config.php', $config_php) !== false);
            $mcp_url      = $scheme . '://' . $host . '/?token=' . $secret_token;

            session_destroy();
            $result = compact('config_php', 'wrote_config', 'mcp_url');
        }
    }
}

// ─── Step 2: Handle form POST ─────────────────────────────────────────────

elseif (isset($_GET['error'])) {
    $step  = 'callback';
    $error = 'Google denied access: ' . htmlspecialchars($_GET['error'])
           . (isset($_GET['error_description']) ? ' — ' . htmlspecialchars($_GET['error_description']) : '');
}

elseif ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $email         = trim($_POST['email']         ?? '');
    $client_id     = trim($_POST['client_id']     ?? '');
    $client_secret = trim($_POST['client_secret'] ?? '');

    if (!$email || !$client_id || !$client_secret) {
        $error = 'All three fields are required.';
    } else {
        $_SESSION['email']         = $email;
        $_SESSION['client_id']     = $client_id;
        $_SESSION['client_secret'] = $client_secret;
        $_SESSION['oauth_state']   = bin2hex(random_bytes(16));

        $auth_url = 'https://accounts.google.com/o/oauth2/v2/auth?' . http_build_query([
            'client_id'     => $client_id,
            'redirect_uri'  => $redirect_uri,
            'response_type' => 'code',
            'scope'         => OAUTH_SCOPES,
            'access_type'   => 'offline',
            'prompt'        => 'consent',
            'state'         => $_SESSION['oauth_state'],
            'login_hint'    => $email,
        ]);

        header('Location: ' . $auth_url);
        exit;
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Google Keep MCP — Setup</title>
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#f0f4f8;color:#1a202c;min-height:100vh;display:flex;align-items:flex-start;justify-content:center;padding:40px 16px}
.card{background:#fff;border-radius:12px;box-shadow:0 2px 16px rgba(0,0,0,.1);width:100%;max-width:620px;overflow:hidden}
.card-header{background:#1a73e8;color:#fff;padding:28px 32px}
.card-header h1{font-size:22px;font-weight:600;letter-spacing:-.3px}
.card-header p{margin-top:6px;font-size:14px;opacity:.85}
.card-body{padding:32px}

/* steps */
.steps{counter-reset:step;margin-bottom:28px}
.step{display:flex;gap:14px;margin-bottom:16px;align-items:flex-start}
.step-num{flex-shrink:0;width:28px;height:28px;border-radius:50%;background:#e8f0fe;color:#1a73e8;font-size:13px;font-weight:700;display:flex;align-items:center;justify-content:center}
.step-body{flex:1;font-size:13px;line-height:1.6;color:#374151}
.step-body strong{display:block;color:#111827;margin-bottom:2px}
.step-body code{background:#f3f4f6;border-radius:3px;padding:1px 5px;font-size:12px}
.step-body a{color:#1a73e8;font-weight:600}

/* form */
.field{margin-bottom:18px}
.field label{display:block;font-size:13px;font-weight:600;color:#374151;margin-bottom:6px}
.field input{width:100%;padding:10px 12px;border:1.5px solid #d1d5db;border-radius:8px;font-size:14px;font-family:monospace;transition:border-color .15s}
.field input[type=email]{font-family:inherit}
.field input:focus{outline:none;border-color:#1a73e8}
.field .hint{font-size:11px;color:#9ca3af;margin-top:4px}
.btn{width:100%;padding:12px;background:#1a73e8;color:#fff;border:none;border-radius:8px;font-size:15px;font-weight:600;cursor:pointer;transition:background .15s}
.btn:hover{background:#1557b0}

/* alerts */
.alert-err{background:#fef2f2;border:1px solid #fca5a5;border-radius:8px;padding:14px 16px;margin-bottom:20px;color:#991b1b;font-size:13px;line-height:1.6;white-space:pre-wrap;word-break:break-word}
.alert-info{background:#e8f0fe;border-radius:8px;padding:14px 16px;margin-bottom:24px;font-size:13px;line-height:1.6;color:#174ea6}
.alert-info a{color:#1a73e8;font-weight:600}

/* result */
.success-banner{background:#d1fae5;border:1px solid #6ee7b7;border-radius:8px;padding:14px 16px;margin-bottom:24px;display:flex;align-items:center;gap:10px;color:#065f46;font-weight:600;font-size:15px}
.res-block{margin-bottom:24px}
.res-block>label{display:block;font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.6px;color:#6b7280;margin-bottom:8px}
.copy-wrap{position:relative}
.copy-wrap textarea{width:100%;padding:12px;border:1.5px solid #e5e7eb;border-radius:8px;font-size:12px;font-family:'SFMono-Regular',Consolas,monospace;background:#f9fafb;color:#111827;resize:none;line-height:1.6;height:150px}
.copy-wrap .copy-btn{position:absolute;top:8px;right:8px;padding:5px 12px;background:#fff;border:1.5px solid #d1d5db;border-radius:6px;font-size:12px;font-weight:600;cursor:pointer;color:#374151}
.copy-wrap .copy-btn:hover{background:#f3f4f6}
.wrote-ok{font-size:12px;color:#059669;margin-top:5px}
.wrote-fail{font-size:12px;color:#b45309;margin-top:5px}
.divider{border:none;border-top:1px solid #e5e7eb;margin:24px 0}
.mcp-block{background:#0f172a;border-radius:10px;padding:20px}
.mcp-block>label{color:#94a3b8;font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.6px;display:block;margin-bottom:4px}
.mcp-block .hint{color:#64748b;font-size:12px;margin-bottom:12px;line-height:1.5}
.mcp-url{color:#4ade80;font-family:monospace;font-size:13px;word-break:break-all;line-height:1.6;margin-bottom:14px}
.mcp-block .copy-btn{width:100%;padding:9px;background:#1e293b;border:1.5px solid #334155;border-radius:7px;font-size:13px;font-weight:600;cursor:pointer;color:#e2e8f0}
.mcp-block .copy-btn:hover{background:#334155}
.warning{background:#fffbeb;border:1px solid #fcd34d;border-radius:8px;padding:14px 16px;margin-top:24px;font-size:13px;line-height:1.6;color:#92400e}
.warning strong{display:block;margin-bottom:4px}
.warning code{background:#fef3c7;border-radius:3px;padding:1px 5px;font-size:12px}
</style>
</head>
<body>
<div class="card">
  <div class="card-header">
    <h1>Google Keep MCP &mdash; Setup</h1>
    <p>One-time OAuth2 setup. Takes about 5 minutes.</p>
  </div>
  <div class="card-body">

<?php if ($result): ?>

    <div class="success-banner">
      <svg width="20" height="20" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5"><path stroke-linecap="round" stroke-linejoin="round" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>
      Authorization successful!
    </div>

    <div class="res-block">
      <label>config.php</label>
      <div class="copy-wrap">
        <textarea id="cfg" readonly><?= htmlspecialchars($result['config_php']) ?></textarea>
        <button class="copy-btn" onclick="cp('cfg',this)">Copy</button>
      </div>
      <?php if ($result['wrote_config']): ?>
        <p class="wrote-ok">&#10003; Written to config.php on the server automatically.</p>
      <?php else: ?>
        <p class="wrote-fail">Could not write automatically &mdash; copy the content above and save as <code>config.php</code> in the project root.</p>
      <?php endif; ?>
    </div>

    <div class="divider"></div>

    <div class="mcp-block">
      <label>Claude.ai MCP Server URL</label>
      <p class="hint">Claude.ai &rarr; Settings &rarr; Integrations &rarr; Add custom integration &rarr; paste as server URL.</p>
      <div class="mcp-url"><?= htmlspecialchars($result['mcp_url']) ?></div>
      <button class="copy-btn" onclick="cpText(<?= json_encode($result['mcp_url']) ?>,this)">Copy URL</button>
    </div>

    <div class="warning">
      <strong>&#9888; Delete this file after setup!</strong>
      <code>rm /var/www/keep.majstors.com/public/setup.php</code>
    </div>

<?php else: ?>

    <?php if ($error): ?>
      <div class="alert-err"><?= $error ?></div>
    <?php endif; ?>

    <div class="alert-info">
      This page will redirect you to Google to authorize access to Google Keep.
      You need a <strong>Google Cloud project</strong> with OAuth2 credentials &mdash; follow the steps below.
    </div>

    <div class="steps">
      <div class="step">
        <div class="step-num">1</div>
        <div class="step-body">
          <strong>Create a Google Cloud project</strong>
          Go to <a href="https://console.cloud.google.com/projectcreate" target="_blank" rel="noopener">console.cloud.google.com/projectcreate</a>,
          give it any name (e.g. <em>keep-mcp</em>), click <strong>Create</strong>.
        </div>
      </div>
      <div class="step">
        <div class="step-num">2</div>
        <div class="step-body">
          <strong>Configure OAuth consent screen</strong>
          <a href="https://console.cloud.google.com/apis/credentials/consent" target="_blank" rel="noopener">APIs &amp; Services &rarr; OAuth consent screen</a>
          &rarr; User type: <strong>External</strong> &rarr; fill in App name and your email &rarr; Save.
          On the last screen click <strong>Publish App</strong> (no verification needed &mdash; this prevents refresh tokens from expiring in 7 days).
        </div>
      </div>
      <div class="step">
        <div class="step-num">3</div>
        <div class="step-body">
          <strong>Create OAuth 2.0 credentials</strong>
          <a href="https://console.cloud.google.com/apis/credentials" target="_blank" rel="noopener">APIs &amp; Services &rarr; Credentials</a>
          &rarr; <strong>+ Create Credentials &rarr; OAuth client ID</strong>
          &rarr; Application type: <strong>Web application</strong>
          &rarr; under <em>Authorized redirect URIs</em> add exactly:
          <br><code><?= htmlspecialchars($redirect_uri) ?></code>
          <br>Click <strong>Create</strong>, then copy the Client ID and Client Secret.
        </div>
      </div>
      <div class="step">
        <div class="step-num">4</div>
        <div class="step-body">
          <strong>Fill in the form below and click Authorize</strong>
          You will be redirected to Google to grant access, then brought back here automatically.
        </div>
      </div>
    </div>

    <form method="post">
      <div class="field">
        <label for="email">Google Email</label>
        <input type="email" id="email" name="email"
               value="<?= htmlspecialchars($_POST['email'] ?? '') ?>"
               placeholder="you@gmail.com" required autofocus>
      </div>
      <div class="field">
        <label for="client_id">Client ID</label>
        <input type="text" id="client_id" name="client_id"
               value="<?= htmlspecialchars($_POST['client_id'] ?? '') ?>"
               placeholder="123456789-abc...apps.googleusercontent.com" required spellcheck="false">
      </div>
      <div class="field">
        <label for="client_secret">Client Secret</label>
        <input type="text" id="client_secret" name="client_secret"
               value="<?= htmlspecialchars($_POST['client_secret'] ?? '') ?>"
               placeholder="GOCSPX-..." required spellcheck="false" autocomplete="off">
        <div class="hint">Never share these values with anyone.</div>
      </div>
      <button type="submit" class="btn">Authorize with Google &rarr;</button>
    </form>

<?php endif; ?>

  </div>
</div>
<script>
function cp(id,btn){navigator.clipboard.writeText(document.getElementById(id).value).then(function(){var o=btn.textContent;btn.textContent='Copied!';setTimeout(function(){btn.textContent=o;},1800);});}
function cpText(t,btn){navigator.clipboard.writeText(t).then(function(){var o=btn.textContent;btn.textContent='Copied!';setTimeout(function(){btn.textContent=o;},1800);});}
</script>
</body>
</html>
