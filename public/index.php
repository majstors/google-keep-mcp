<?php
/**
 * Google Keep MCP — HTTP entry point
 *
 * Implements MCP Streamable HTTP transport (protocol version 2024-11-05).
 * Delegates tool calls to keep-mcp.php which speaks directly to Google's Keep API.
 *
 * Requirements:
 *   - PHP 7.4+, cURL extension
 *   - config.php in the project root (copy from config.php.example)
 *   - DocumentRoot must point to this public/ directory
 *
 * @see https://github.com/stevan-majstorovic/google-keep-mcp
 */

require __DIR__ . '/../config.php';
require __DIR__ . '/../keep-mcp.php';

define('LOG_FILE', __DIR__ . '/../debug.log');

function mcp_log($msg)
{
    if (!DEBUG_MODE) return;
    file_put_contents(LOG_FILE, date('H:i:s') . ' ' . $msg . "\n", FILE_APPEND);
}

mcp_log('=== REQUEST START ===');

// ─── CORS ─────────────────────────────────────────────────────────────────────

header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: POST, GET, DELETE, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type, Authorization, Mcp-Session-Id');
header('Access-Control-Expose-Headers: Mcp-Session-Id');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(204);
    exit;
}

// ─── Auth ─────────────────────────────────────────────────────────────────────

$auth = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
if (!$auth && function_exists('apache_request_headers')) {
    $headers = apache_request_headers();
    $auth    = $headers['Authorization'] ?? '';
}
if (!$auth && isset($_GET['token'])) {
    $auth = 'Bearer ' . $_GET['token'];
}

mcp_log('Method: ' . $_SERVER['REQUEST_METHOD'] . ', auth: ' . ($auth ? 'present' : 'MISSING'));

if ($auth !== 'Bearer ' . SECRET_TOKEN) {
    mcp_log('Auth FAILED');
    http_response_code(401);
    header('WWW-Authenticate: Bearer realm="keep-mcp"');
    exit;
}

// ─── Routing ──────────────────────────────────────────────────────────────────

$method = $_SERVER['REQUEST_METHOD'];

if ($method === 'GET') {
    handle_get();
} elseif ($method === 'DELETE') {
    http_response_code(200);
} elseif ($method === 'POST') {
    handle_post();
} else {
    http_response_code(405);
}

// ─── Handlers ─────────────────────────────────────────────────────────────────

function handle_get()
{
    header('Content-Type: text/event-stream');
    header('Cache-Control: no-cache');
    header('X-Accel-Buffering: no');

    while (!connection_aborted()) {
        echo ": ping\n\n";
        ob_flush();
        flush();
        sleep(15);
    }
}

function handle_post()
{
    $body = file_get_contents('php://input');
    $msg  = json_decode($body, true);

    mcp_log('POST body len: ' . strlen($body));

    if ($msg === null || !isset($msg['method'])) {
        http_response_code(400);
        send_response(jsonrpc_error(null, -32700, 'Parse error'));
        return;
    }

    $accept    = $_SERVER['HTTP_ACCEPT'] ?? '';
    $wants_sse = strpos($accept, 'text/event-stream') !== false;

    mcp_log('MCP method: ' . $msg['method']);

    if ($msg['method'] === 'initialize') {
        header('Mcp-Session-Id: ' . bin2hex(random_bytes(16)));
        send_response([
            'jsonrpc' => '2.0',
            'id'      => $msg['id'],
            'result'  => [
                'protocolVersion' => '2024-11-05',
                'capabilities'    => ['tools' => ['listChanged' => false]],
                'serverInfo'      => ['name' => 'keep-mcp', 'version' => '2.0.0'],
            ],
        ], $wants_sse);
        return;
    }

    if (strpos($msg['method'], 'notifications/') === 0) {
        http_response_code(202);
        return;
    }

    $result = keep_mcp_dispatch($msg);
    mcp_log('Response: ' . substr(json_encode($result), 0, 200));
    send_response($result, $wants_sse);
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

function send_response(array $data, $sse = false)
{
    if ($sse) {
        header('Content-Type: text/event-stream');
        header('Cache-Control: no-cache');
        echo "event: message\n";
        echo 'data: ' . json_encode($data) . "\n\n";
        echo "event: close\ndata: {}\n\n";
    } else {
        header('Content-Type: application/json');
        echo json_encode($data);
    }
}

function jsonrpc_error($id, $code, $message)
{
    return ['jsonrpc' => '2.0', 'id' => $id, 'error' => ['code' => $code, 'message' => $message]];
}
