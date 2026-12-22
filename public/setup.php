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
        'androidId'                    => sprintf('%016x', abs(crc32($email))),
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
        $msg = $parsed['Error'];
        if ($msg === 'BadAuthentication') {
            throw new RuntimeException(
                'Pogrešni kredencijali. Koristi App Password (ne tvoju normalnu lozinku). ' .
                'Napravi ga na: myaccount.google.com/apppasswords'
            );
        }
        if ($msg === 'NeedsBrowser') {
            throw new RuntimeException(
                'Google zahteva verifikaciju u browseru. Pokušaj ponovo, ili privremeno ' .
                'isključi "Unusual activity" obaveštenja na svom nalogu.'
            );
        }
        throw new RuntimeException('Google greška: ' . htmlspecialchars($msg));
    }

    if (empty($parsed['Token'])) {
        throw new RuntimeException(
            'Google nije vratio token. Odgovor: ' . htmlspecialchars(substr($resp, 0, 300))
        );
    }

    return $parsed['Token'];
}

// ─── Handle POST ──────────────────────────────────────────────────────────

$result = null;
$error  = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $email    = trim($_POST['email']    ?? '');
    $password = trim($_POST['password'] ?? '');

    if (!$email || !$password) {
        $error = 'Unesite email i App Password.';
    } else {
        try {
            $master_token = setup_get_master_token($email, $password);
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

            $result = compact('master_token', 'secret_token', 'config_php', 'wrote_config', 'mcp_url');
        } catch (Exception $e) {
            $error = $e->getMessage();
        }
    }
}
?>
<!DOCTYPE html>
<html lang="sr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Google Keep MCP — Setup</title>
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#f0f4f8;color:#1a202c;min-height:100vh;display:flex;align-items:flex-start;justify-content:center;padding:40px 16px}
.card{background:#fff;border-radius:12px;box-shadow:0 2px 16px rgba(0,0,0,.1);width:100%;max-width:560px;overflow:hidden}
.card-header{background:#1a73e8;color:#fff;padding:28px 32px}
.card-header h1{font-size:22px;font-weight:600;letter-spacing:-.3px}
.card-header p{margin-top:6px;font-size:14px;opacity:.85}
.card-body{padding:32px}

/* pre-form note */
.prereq{background:#e8f0fe;border-radius:8px;padding:14px 16px;margin-bottom:24px;font-size:13px;line-height:1.6;color:#174ea6}
.prereq a{color:#1a73e8;font-weight:600}

/* form */
.field{margin-bottom:20px}
.field label{display:block;font-size:13px;font-weight:600;color:#374151;margin-bottom:6px}
.field input{width:100%;padding:10px 12px;border:1.5px solid #d1d5db;border-radius:8px;font-size:14px;transition:border-color .15s}
.field input:focus{outline:none;border-color:#1a73e8}
.btn{width:100%;padding:12px;background:#1a73e8;color:#fff;border:none;border-radius:8px;font-size:15px;font-weight:600;cursor:pointer;transition:background .15s}
.btn:hover{background:#1557b0}
.btn:disabled{background:#9ca3af;cursor:not-allowed}

/* error */
.alert-err{background:#fef2f2;border:1px solid #fca5a5;border-radius:8px;padding:14px 16px;margin-bottom:20px;color:#991b1b;font-size:14px}

/* result */
.result-section{margin-top:0}
.success-banner{background:#d1fae5;border:1px solid #6ee7b7;border-radius:8px;padding:14px 16px;margin-bottom:24px;display:flex;align-items:center;gap:10px;color:#065f46;font-weight:600}
.success-banner svg{flex-shrink:0}

.res-block{margin-bottom:20px}
.res-block label{display:block;font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.6px;color:#6b7280;margin-bottom:6px}
.copy-row{display:flex;gap:8px}
.copy-row input,.copy-row textarea{flex:1;padding:9px 12px;border:1.5px solid #e5e7eb;border-radius:8px;font-size:13px;font-family:monospace;background:#f9fafb;color:#111827;resize:none}
.copy-row textarea{height:120px;line-height:1.5}
.copy-btn{flex-shrink:0;padding:9px 14px;background:#f3f4f6;border:1.5px solid #e5e7eb;border-radius:8px;font-size:13px;font-weight:600;cursor:pointer;color:#374151;transition:background .15s;white-space:nowrap}
.copy-btn:hover{background:#e5e7eb}

.mcp-url-block{background:#1a1a2e;border-radius:10px;padding:20px 20px 16px}
.mcp-url-block label{color:#a0aec0;font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.6px;display:block;margin-bottom:10px}
.mcp-url-value{color:#68d391;font-family:monospace;font-size:13px;word-break:break-all;line-height:1.6;margin-bottom:12px}
.mcp-url-block .copy-btn{background:#2d3748;border-color:#4a5568;color:#e2e8f0;width:100%}
.mcp-url-block .copy-btn:hover{background:#4a5568}

.wrote-ok{font-size:12px;color:#059669;margin-top:4px;display:flex;align-items:center;gap:5px}
.wrote-fail{font-size:12px;color:#b45309;margin-top:4px}

.warning{background:#fffbeb;border:1px solid #fcd34d;border-radius:8px;padding:14px 16px;margin-top:24px;font-size:13px;line-height:1.6;color:#92400e}
.warning strong{display:block;margin-bottom:4px}

.divider{border:none;border-top:1px solid #e5e7eb;margin:24px 0}
</style>
</head>
<body>

<div class="card">
  <div class="card-header">
    <h1>Google Keep MCP — Setup</h1>
    <p>Jednokratna konfiguracija. Popuni formu i dobićeš sve što ti treba.</p>
  </div>

  <div class="card-body">

<?php if ($result): ?>

    <div class="result-section">

      <div class="success-banner">
        <svg width="20" height="20" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5">
          <path stroke-linecap="round" stroke-linejoin="round" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z"/>
        </svg>
        Master token uspešno pribavljen!
      </div>

      <?php if ($result['wrote_config']): ?>
        <p class="wrote-ok">
          <svg width="14" height="14" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5"><path stroke-linecap="round" stroke-linejoin="round" d="M5 13l4 4L19 7"/></svg>
          config.php je automatski upisan na serveru.
        </p>
        <div style="margin-bottom:20px"></div>
      <?php else: ?>
        <div class="res-block">
          <label>config.php — kopiraj ručno (web server nema write permisiju)</label>
          <div class="copy-row">
            <textarea id="cfg" readonly><?= htmlspecialchars($result['config_php']) ?></textarea>
            <button class="copy-btn" onclick="cp('cfg',this)">Kopiraj</button>
          </div>
          <div class="wrote-fail">Automatski upis nije uspeo — sačuvaj sadržaj iznad u <code>config.php</code> u rootu projekta.</div>
        </div>
      <?php endif; ?>

      <div class="res-block">
        <label>Google Master Token</label>
        <div class="copy-row">
          <input id="mt" type="text" readonly value="<?= htmlspecialchars($result['master_token']) ?>">
          <button class="copy-btn" onclick="cp('mt',this)">Kopiraj</button>
        </div>
      </div>

      <div class="res-block">
        <label>Secret Token (za autentikaciju MCP endpointa)</label>
        <div class="copy-row">
          <input id="st" type="text" readonly value="<?= htmlspecialchars($result['secret_token']) ?>">
          <button class="copy-btn" onclick="cp('st',this)">Kopiraj</button>
        </div>
      </div>

      <hr class="divider">

      <div class="mcp-url-block">
        <label>URL za Claude.ai MCP konekciju</label>
        <div class="mcp-url-value" id="mu"><?= htmlspecialchars($result['mcp_url']) ?></div>
        <button class="copy-btn" onclick="cpText('<?= htmlspecialchars($result['mcp_url'], ENT_QUOTES) ?>',this)">Kopiraj URL</button>
      </div>
      <p style="font-size:12px;color:#6b7280;margin-top:8px;line-height:1.5">
        U Claude.ai → Settings → Integrations → Add MCP server: unesi ovaj URL kao <strong>Server URL</strong>.
        Token je već u URL-u kao <code>?token=</code> parametar, nije potreban poseban Authorization header.
      </p>

      <div class="warning">
        <strong>⚠ Obriši ovaj fajl nakon setup-a!</strong>
        <code>rm /var/www/keep.majstors.com/public/setup.php</code><br>
        Setup stranica prima App Password — ne ostavljaj je dostupnom.
      </div>

    </div>

<?php else: ?>

    <?php if ($error): ?>
      <div class="alert-err"><?= $error ?></div>
    <?php endif; ?>

    <div class="prereq">
      <strong>Pre nego što počneš:</strong><br>
      Trebaš Google <strong>App Password</strong> (ne svoju normalnu lozinku).<br>
      Napravi ga na:
      <a href="https://myaccount.google.com/apppasswords" target="_blank" rel="noopener">
        myaccount.google.com/apppasswords
      </a>
      — zahteva uključenu 2FA.
    </div>

    <form method="post">
      <div class="field">
        <label for="email">Google Email</label>
        <input type="email" id="email" name="email"
               value="<?= htmlspecialchars($_POST['email'] ?? '') ?>"
               placeholder="ime@gmail.com" required autofocus>
      </div>
      <div class="field">
        <label for="password">App Password</label>
        <input type="password" id="password" name="password"
               placeholder="xxxx xxxx xxxx xxxx" required autocomplete="off">
      </div>
      <button type="submit" class="btn">Pribavi token i konfiguriši</button>
    </form>

<?php endif; ?>

  </div><!-- .card-body -->
</div><!-- .card -->

<script>
function cp(id, btn) {
  var el = document.getElementById(id);
  var val = el.tagName === 'TEXTAREA' ? el.value : el.value;
  navigator.clipboard.writeText(val).then(function() {
    var orig = btn.textContent;
    btn.textContent = 'Kopirano!';
    setTimeout(function(){ btn.textContent = orig; }, 1800);
  });
}
function cpText(text, btn) {
  navigator.clipboard.writeText(text).then(function() {
    var orig = btn.textContent;
    btn.textContent = 'Kopirano!';
    setTimeout(function(){ btn.textContent = orig; }, 1800);
  });
}
</script>

</body>
</html>
