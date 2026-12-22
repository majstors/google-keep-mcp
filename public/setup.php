<?php
/**
 * Google Keep MCP — One-Time Setup
 *
 * Enter your Google email and App Password to:
 *   1. Obtain the Google Master Token (aas_et/...)
 *   2. Generate a SECRET_TOKEN
 *   3. Write config.php automatically
 *
 * !! DELETE THIS FILE after setup is complete !!
 */

// ─── Google auth constants ─────────────────────────────────────────────────

define('SETUP_AUTH_URL',   'https://android.clients.google.com/auth');
define('SETUP_USER_AGENT', 'GoogleAuth/1.4');
define('SETUP_APP_SIG',    '38918a453d07199354f8b19af05ec6562ced5788');
define('SETUP_B64_KEY',
    'AAAAgMom/1a/v0lblO2Ubrt60J2gcuXSljGFQXgcyZWveWLEwo6prwgi3' .
    'iJIZdodyhKZQrNWp5nKJ3srRXcUW+F1BD3baEVGcmEgqaLZUNBjm057pK' .
    'RI16kB0YppeGx5qIQ5QjKzsR8ETQbKLNWgRY0QRNVz34kMJR3P/LgHax/' .
    '6rmf5AAAAAwEAAQ=='
);

// ─── RSA helpers ──────────────────────────────────────────────────────────

function setup_asn_len(int $n): string
{
    if ($n < 0x80)  return chr($n);
    if ($n < 0x100) return "\x81" . chr($n);
    return "\x82" . chr(($n >> 8) & 0xff) . chr($n & 0xff);
}

function setup_asn_int(string $bytes): string
{
    if (ord($bytes[0]) & 0x80) $bytes = "\x00" . $bytes;
    return "\x02" . setup_asn_len(strlen($bytes)) . $bytes;
}

function setup_rsa_pem(string $modulus, string $exponent): string
{
    $n    = setup_asn_int($modulus);
    $e    = setup_asn_int($exponent);
    $rsa  = "\x30" . setup_asn_len(strlen($n) + strlen($e)) . $n . $e;
    $algo = "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";
    $bits = "\x03" . setup_asn_len(strlen($rsa) + 1) . "\x00" . $rsa;
    $spki = "\x30" . setup_asn_len(strlen($algo) + strlen($bits)) . $algo . $bits;
    return "-----BEGIN PUBLIC KEY-----\n"
        . chunk_split(base64_encode($spki), 64, "\n")
        . "-----END PUBLIC KEY-----\n";
}

function setup_construct_signature(string $email, string $password): string
{
    $bin = base64_decode(SETUP_B64_KEY);
    $pos = 0;

    $mod_len  = unpack('N', substr($bin, $pos, 4))[1]; $pos += 4;
    $modulus  = substr($bin, $pos, $mod_len);           $pos += $mod_len;
    $exp_len  = unpack('N', substr($bin, $pos, 4))[1]; $pos += 4;
    $exponent = substr($bin, $pos, $exp_len);

    // key_to_struct matches gpsoauth exactly (fixed prefix bytes for this key)
    $struct  = "\x00\x00\x00\x80" . $modulus . "\x00\x00\x00\x03" . $exponent;
    $key_sig = substr(sha1($struct, true), 0, 4);

    $pem = setup_rsa_pem($modulus, $exponent);

    if (!openssl_public_encrypt($email . "\x00" . $password, $encrypted, $pem, OPENSSL_PKCS1_OAEP_PADDING)) {
        throw new RuntimeException('RSA encryption failed: ' . openssl_error_string());
    }

    return rtrim(strtr(base64_encode("\x00" . $key_sig . $encrypted), '+/', '-_'), '=');
}

// ─── Master token retrieval ───────────────────────────────────────────────

function setup_get_master_token(string $email, string $password): string
{
    $sig  = setup_construct_signature($email, $password);
    $data = http_build_query([
        'accountType'                  => 'HOSTED_OR_GOOGLE',
        'Email'                        => $email,
        'has_permission'               => '1',
        'add_account'                  => '1',
        'EncryptedPasswd'              => $sig,
        'service'                      => 'ac2dm',
        'source'                       => 'android',
        'androidId'                    => '0000000000000000',
        'device_country'               => 'us',
        'operatorCountry'              => 'us',
        'lang'                         => 'en',
        'sdk_version'                  => '17',
        'google_play_services_version' => '240913000',
        'client_sig'                   => SETUP_APP_SIG,
        'callerSig'                    => SETUP_APP_SIG,
        'droidguard_results'           => 'dummy123',
    ]);

    $ch = curl_init(SETUP_AUTH_URL);
    curl_setopt_array($ch, [
        CURLOPT_POST           => true,
        CURLOPT_POSTFIELDS     => $data,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_FOLLOWLOCATION => true,
        CURLOPT_USERAGENT      => SETUP_USER_AGENT,
        CURLOPT_HTTPHEADER     => [
            'Content-Type: application/x-www-form-urlencoded',
            'Accept-Encoding: identity',
        ],
        CURLOPT_HTTP_VERSION   => CURL_HTTP_VERSION_1_1,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_TIMEOUT        => 15,
    ]);

    $resp = curl_exec($ch);
    $err  = curl_error($ch);
    curl_close($ch);

    if ($resp === false) {
        throw new RuntimeException('Network error: ' . $err);
    }

    $parsed = [];
    foreach (explode("\n", trim($resp)) as $line) {
        if ($line === '') continue;
        [$k, $v] = array_pad(explode('=', $line, 2), 2, '');
        $parsed[$k] = $v;
    }

    if (isset($parsed['Error'])) {
        $msg    = $parsed['Error'];
        $detail = isset($parsed['ErrorDetail']) ? ' (' . $parsed['ErrorDetail'] . ')' : '';
        $info   = isset($parsed['Info'])        ? ' — Info: ' . $parsed['Info']       : '';
        if ($msg === 'BadAuthentication') {
            throw new RuntimeException(
                'Bad credentials' . $detail . '. Make sure you are using an App Password — not your regular Google password. '
                . 'Create one at myaccount.google.com/apppasswords (requires 2FA).' . $info
            );
        }
        if ($msg === 'NeedsBrowser') {
            throw new RuntimeException(
                'Google requires browser verification. Dismiss any "Unusual activity" security alerts '
                . 'on your account and try again.' . $detail . $info
            );
        }
        throw new RuntimeException('Google error: ' . htmlspecialchars($msg . $detail . $info)
            . "\n\nFull response:\n" . htmlspecialchars(substr($resp, 0, 500)));
    }

    if (empty($parsed['Token'])) {
        throw new RuntimeException(
            'Google did not return a token. Full response: ' . htmlspecialchars(substr($resp, 0, 500))
        );
    }

    return $parsed['Token'];
}

// ─── Shared: build config + result ───────────────────────────────────────

function setup_build_result(string $email, string $master_token): array
{
    $secret_token = bin2hex(random_bytes(32));

    $config_php = "<?php\n"
        . "define('GOOGLE_EMAIL',        " . var_export($email, true) . ");\n"
        . "define('GOOGLE_MASTER_TOKEN', " . var_export($master_token, true) . ");\n"
        . "define('SECRET_TOKEN',        " . var_export($secret_token, true) . ");\n"
        . "define('DEBUG_MODE',          false);\n";

    $config_path  = __DIR__ . '/../config.php';
    $wrote_config = (@file_put_contents($config_path, $config_php) !== false);

    $scheme  = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
    $host    = $_SERVER['HTTP_HOST'];
    $mcp_url = $scheme . '://' . $host . '/?token=' . $secret_token;

    return compact('config_php', 'wrote_config', 'mcp_url');
}

// ─── Handle POST ──────────────────────────────────────────────────────────

$result = null;
$error  = null;
$active_tab = 'app';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $mode  = $_POST['mode'] ?? 'app';
    $email = trim($_POST['email'] ?? '');
    $active_tab = $mode;

    if ($mode === 'token') {
        // Direct master token entry — no RSA needed
        $master_token = trim($_POST['master_token'] ?? '');
        if (!$email || !$master_token) {
            $error = 'Email and Master Token are required.';
        } elseif (strpos($master_token, 'aas_et/') !== 0) {
            $error = 'Master Token must start with "aas_et/".';
        } else {
            $result = setup_build_result($email, $master_token);
        }
    } else {
        // App Password → RSA → Google API
        $password = preg_replace('/\s+/', '', trim($_POST['password'] ?? ''));
        if (!$email || !$password) {
            $error = 'Email and App Password are required.';
        } else {
            try {
                $master_token = setup_get_master_token($email, $password);
                $result = setup_build_result($email, $master_token);
            } catch (Exception $e) {
                $error = $e->getMessage();
            }
        }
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
.card{background:#fff;border-radius:12px;box-shadow:0 2px 16px rgba(0,0,0,.1);width:100%;max-width:580px;overflow:hidden}
.card-header{background:#1a73e8;color:#fff;padding:28px 32px}
.card-header h1{font-size:22px;font-weight:600;letter-spacing:-.3px}
.card-header p{margin-top:6px;font-size:14px;opacity:.85}
.card-body{padding:32px}

.tabs{display:flex;gap:0;margin-bottom:24px;border-bottom:2px solid #e5e7eb}
.tab-btn{padding:10px 18px;background:none;border:none;font-size:14px;font-weight:600;color:#6b7280;cursor:pointer;border-bottom:2px solid transparent;margin-bottom:-2px;transition:color .15s,border-color .15s}
.tab-btn.active{color:#1a73e8;border-bottom-color:#1a73e8}
.tab-panel{display:none}.tab-panel.active{display:block}

.prereq{background:#e8f0fe;border-radius:8px;padding:14px 16px;margin-bottom:24px;font-size:13px;line-height:1.6;color:#174ea6}
.prereq a{color:#1a73e8;font-weight:600}
.prereq2{background:#fef3c7;border-radius:8px;padding:14px 16px;margin-bottom:24px;font-size:13px;line-height:1.6;color:#78350f}

.field{margin-bottom:20px}
.field label{display:block;font-size:13px;font-weight:600;color:#374151;margin-bottom:6px}
.field input{width:100%;padding:10px 12px;border:1.5px solid #d1d5db;border-radius:8px;font-size:14px;transition:border-color .15s}
.field input:focus{outline:none;border-color:#1a73e8}
.btn{width:100%;padding:12px;background:#1a73e8;color:#fff;border:none;border-radius:8px;font-size:15px;font-weight:600;cursor:pointer;transition:background .15s}
.btn:hover{background:#1557b0}

.alert-err{background:#fef2f2;border:1px solid #fca5a5;border-radius:8px;padding:14px 16px;margin-bottom:20px;color:#991b1b;font-size:14px;line-height:1.5;white-space:pre-wrap;word-break:break-word}

.success-banner{background:#d1fae5;border:1px solid #6ee7b7;border-radius:8px;padding:14px 16px;margin-bottom:24px;display:flex;align-items:center;gap:10px;color:#065f46;font-weight:600;font-size:15px}
.success-banner svg{flex-shrink:0}

.res-block{margin-bottom:24px}
.res-block>label{display:block;font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.6px;color:#6b7280;margin-bottom:8px}
.copy-wrap{position:relative}
.copy-wrap textarea{width:100%;padding:12px;border:1.5px solid #e5e7eb;border-radius:8px;font-size:12.5px;font-family:'SFMono-Regular',Consolas,monospace;background:#f9fafb;color:#111827;resize:none;line-height:1.6;height:140px}
.copy-wrap .copy-btn{position:absolute;top:8px;right:8px;padding:5px 12px;background:#fff;border:1.5px solid #d1d5db;border-radius:6px;font-size:12px;font-weight:600;cursor:pointer;color:#374151;transition:background .15s}
.copy-wrap .copy-btn:hover{background:#f3f4f6}

.wrote-note{font-size:12px;margin-top:6px;line-height:1.5}
.wrote-ok{color:#059669}
.wrote-fail{color:#b45309}

.divider{border:none;border-top:1px solid #e5e7eb;margin:24px 0}

.mcp-block{background:#0f172a;border-radius:10px;padding:20px}
.mcp-block>label{color:#94a3b8;font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.6px;display:block;margin-bottom:4px}
.mcp-block .hint{color:#64748b;font-size:12px;margin-bottom:12px;line-height:1.5}
.mcp-url{color:#4ade80;font-family:'SFMono-Regular',Consolas,monospace;font-size:13px;word-break:break-all;line-height:1.6;margin-bottom:14px}
.mcp-block .copy-btn{width:100%;padding:9px;background:#1e293b;border:1.5px solid #334155;border-radius:7px;font-size:13px;font-weight:600;cursor:pointer;color:#e2e8f0;transition:background .15s}
.mcp-block .copy-btn:hover{background:#334155}

.warning{background:#fffbeb;border:1px solid #fcd34d;border-radius:8px;padding:14px 16px;margin-top:24px;font-size:13px;line-height:1.6;color:#92400e}
.warning strong{display:block;margin-bottom:4px;font-size:13.5px}
.warning code{background:#fef3c7;border-radius:3px;padding:1px 5px;font-size:12px}
</style>
</head>
<body>

<div class="card">
  <div class="card-header">
    <h1>Google Keep MCP &mdash; Setup</h1>
    <p>One-time setup. Enter your credentials to generate config.php and your Claude MCP URL.</p>
  </div>

  <div class="card-body">

<?php if ($result): ?>

    <div class="success-banner">
      <svg width="20" height="20" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5">
        <path stroke-linecap="round" stroke-linejoin="round" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z"/>
      </svg>
      Master token retrieved successfully.
    </div>

    <div class="res-block">
      <label>config.php</label>
      <div class="copy-wrap">
        <textarea id="cfg" readonly><?= htmlspecialchars($result['config_php']) ?></textarea>
        <button class="copy-btn" onclick="cp('cfg',this)">Copy</button>
      </div>
      <?php if ($result['wrote_config']): ?>
        <p class="wrote-note wrote-ok">&#10003; Written to config.php on the server automatically.</p>
      <?php else: ?>
        <p class="wrote-note wrote-fail">Could not write automatically &mdash; copy the content above and save it as <code>config.php</code> in the project root.</p>
      <?php endif; ?>
    </div>

    <div class="divider"></div>

    <div class="mcp-block">
      <label>Claude.ai MCP Server URL</label>
      <p class="hint">Go to Claude.ai &rarr; Settings &rarr; Integrations &rarr; Add custom integration &rarr; paste this URL as the server URL.</p>
      <div class="mcp-url" id="mcp-url"><?= htmlspecialchars($result['mcp_url']) ?></div>
      <button class="copy-btn" onclick="cpText(<?= json_encode($result['mcp_url']) ?>,this)">Copy URL</button>
    </div>

    <div class="warning">
      <strong>&#9888; Delete this file after setup!</strong>
      <code>rm /var/www/keep.majstors.com/public/setup.php</code><br>
      This page accepts your App Password &mdash; do not leave it publicly accessible.
    </div>

<?php else: ?>

    <?php if ($error): ?>
      <div class="alert-err"><?= $error ?></div>
    <?php endif; ?>

    <div class="tabs">
      <button class="tab-btn <?= $active_tab === 'app' ? 'active' : '' ?>" onclick="switchTab('app')">App Password</button>
      <button class="tab-btn <?= $active_tab === 'token' ? 'active' : '' ?>" onclick="switchTab('token')">I already have a token</button>
    </div>

    <!-- Tab 1: App Password -->
    <div id="tab-app" class="tab-panel <?= $active_tab === 'app' ? 'active' : '' ?>">
      <div class="prereq">
        <strong>Before you begin:</strong><br>
        You need a Google <strong>App Password</strong> &mdash; not your regular Google password.<br>
        Create one at
        <a href="https://myaccount.google.com/apppasswords" target="_blank" rel="noopener">myaccount.google.com/apppasswords</a>
        (requires 2-step verification to be enabled).
        Spaces in the password are stripped automatically.
      </div>
      <form method="post">
        <input type="hidden" name="mode" value="app">
        <div class="field">
          <label for="email1">Google Email</label>
          <input type="email" id="email1" name="email"
                 value="<?= $active_tab === 'app' ? htmlspecialchars($_POST['email'] ?? '') : '' ?>"
                 placeholder="you@gmail.com" required>
        </div>
        <div class="field">
          <label for="password">App Password</label>
          <input type="password" id="password" name="password"
                 placeholder="xxxx xxxx xxxx xxxx" required autocomplete="off">
        </div>
        <button type="submit" class="btn">Get Token &amp; Configure</button>
      </form>
    </div>

    <!-- Tab 2: Direct token entry -->
    <div id="tab-token" class="tab-panel <?= $active_tab === 'token' ? 'active' : '' ?>">
      <div class="prereq2">
        Already ran the Python script or obtained the token another way?
        Paste it here &mdash; this will generate config.php and your MCP URL without calling Google.
      </div>
      <form method="post">
        <input type="hidden" name="mode" value="token">
        <div class="field">
          <label for="email2">Google Email</label>
          <input type="email" id="email2" name="email"
                 value="<?= $active_tab === 'token' ? htmlspecialchars($_POST['email'] ?? '') : '' ?>"
                 placeholder="you@gmail.com" required>
        </div>
        <div class="field">
          <label for="master_token">Master Token</label>
          <input type="text" id="master_token" name="master_token"
                 value="<?= htmlspecialchars($_POST['master_token'] ?? '') ?>"
                 placeholder="aas_et/..." required autocomplete="off" spellcheck="false">
        </div>
        <button type="submit" class="btn">Configure</button>
      </form>
    </div>

<?php endif; ?>

  </div>
</div>

<script>
function cp(id, btn) {
  navigator.clipboard.writeText(document.getElementById(id).value).then(function() {
    var o = btn.textContent; btn.textContent = 'Copied!';
    setTimeout(function(){ btn.textContent = o; }, 1800);
  });
}
function cpText(text, btn) {
  navigator.clipboard.writeText(text).then(function() {
    var o = btn.textContent; btn.textContent = 'Copied!';
    setTimeout(function(){ btn.textContent = o; }, 1800);
  });
}
function switchTab(name) {
  document.querySelectorAll('.tab-btn').forEach(function(b){ b.classList.remove('active'); });
  document.querySelectorAll('.tab-panel').forEach(function(p){ p.classList.remove('active'); });
  document.querySelector('.tab-btn[onclick*="' + name + '"]').classList.add('active');
  document.getElementById('tab-' + name).classList.add('active');
}
</script>

</body>
</html>
