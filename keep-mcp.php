<?php
/**
 * Google Keep MCP — Pure PHP implementation
 *
 * Replaces the Python keep-mcp subprocess with direct HTTP calls to Google's
 * Keep API. Implements the same MCP tools as the Python version.
 *
 * Required constants (from config.php): GOOGLE_EMAIL, GOOGLE_MASTER_TOKEN
 */

const KEEP_AUTH_URL  = 'https://android.clients.google.com/auth';
const KEEP_API_URL   = 'https://www.googleapis.com/notes/v1/';
const KEEP_MCP_LABEL = 'keep-mcp';
const KEEP_APP_SIG   = '38918a453d07199354f8b19af05ec6562ced5788';
const KEEP_SCOPES    = 'oauth2:https://www.googleapis.com/auth/memento https://www.googleapis.com/auth/reminders';

// ─── Authentication ───────────────────────────────────────────────────────────

function keep_get_auth_token(): string
{
    $email  = GOOGLE_EMAIL;
    $token  = GOOGLE_MASTER_TOKEN;
    $dev_id = sprintf('%012x', abs(crc32($email)));

    $data = http_build_query([
        'accountType'                  => 'HOSTED_OR_GOOGLE',
        'Email'                        => $email,
        'has_permission'               => '1',
        'EncryptedPasswd'              => $token,
        'service'                      => KEEP_SCOPES,
        'source'                       => 'android',
        'androidId'                    => $dev_id,
        'app'                          => 'com.google.android.keep',
        'client_sig'                   => KEEP_APP_SIG,
        'device_country'               => 'us',
        'operatorCountry'              => 'us',
        'lang'                         => 'en',
        'sdk_version'                  => '17',
        'google_play_services_version' => '240913000',
    ]);

    $ch = curl_init(KEEP_AUTH_URL);
    curl_setopt_array($ch, [
        CURLOPT_POST           => true,
        CURLOPT_POSTFIELDS     => $data,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_HTTPHEADER     => [
            'Accept-Encoding: identity',
            'Content-Type: application/x-www-form-urlencoded',
            'User-Agent: GoogleAuth/1.4',
        ],
        CURLOPT_HTTP_VERSION   => CURL_HTTP_VERSION_1_1,
        CURLOPT_SSL_VERIFYPEER => true,
    ]);

    $resp = curl_exec($ch);
    $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $err  = curl_error($ch);
    curl_close($ch);

    if ($resp === false) throw new RuntimeException("Auth cURL error: $err");

    $kv = keep_parse_kv($resp);
    if (!isset($kv['Auth'])) {
        throw new RuntimeException('Keep auth failed: ' . ($kv['Error'] ?? "HTTP $code"));
    }
    return $kv['Auth'];
}

function keep_parse_kv(string $text): array
{
    $r = [];
    foreach (explode("\n", $text) as $line) {
        $line = trim($line);
        $pos  = strpos($line, '=');
        if ($pos !== false) $r[substr($line, 0, $pos)] = substr($line, $pos + 1);
    }
    return $r;
}

// ─── Keep API ────────────────────────────────────────────────────────────────

function keep_sync(string $auth, array $nodes = [], ?array $labels = null, ?string $version = null): array
{
    $params = [
        'nodes'           => $nodes,
        'clientTimestamp' => keep_ts(),
        'requestHeader'   => [
            'clientSessionId' => keep_session_id(),
            'clientPlatform'  => 'ANDROID',
            'clientVersion'   => ['major' => '9', 'minor' => '9', 'build' => '9', 'revision' => '9'],
            'capabilities'    => [
                ['type' => 'NC'], ['type' => 'PI'], ['type' => 'LB'], ['type' => 'AN'],
                ['type' => 'SH'], ['type' => 'DR'], ['type' => 'TR'], ['type' => 'IN'],
                ['type' => 'SNB'], ['type' => 'MI'], ['type' => 'CO'],
            ],
        ],
    ];
    if ($version !== null) $params['targetVersion'] = $version;
    if ($labels !== null)  $params['userInfo'] = ['labels' => $labels];

    $ch = curl_init(KEEP_API_URL . 'changes');
    curl_setopt_array($ch, [
        CURLOPT_POST           => true,
        CURLOPT_POSTFIELDS     => json_encode($params),
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_HTTPHEADER     => [
            'Authorization: OAuth ' . $auth,
            'Content-Type: application/json',
            'User-Agent: x-gkeepapi/0.17.1 (https://github.com/kiwiz/gkeepapi)',
        ],
        CURLOPT_HTTP_VERSION   => CURL_HTTP_VERSION_1_1,
    ]);

    $body = curl_exec($ch);
    $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $err  = curl_error($ch);
    curl_close($ch);

    if ($body === false) throw new RuntimeException("Keep API cURL error: $err");
    $data = json_decode($body, true);
    if ($data === null) throw new RuntimeException("Keep API invalid JSON (HTTP $code)");
    if (isset($data['error'])) throw new RuntimeException('Keep API: ' . ($data['error']['message'] ?? "HTTP $code"));
    return $data;
}

/**
 * Authenticate + full sync. Returns [auth_token, all_nodes, labels_map, version].
 */
function keep_client(): array
{
    $auth       = keep_get_auth_token();
    $all_nodes  = [];
    $all_labels = [];
    $version    = null;

    do {
        $resp = keep_sync($auth, [], null, $version);

        foreach ($resp['userInfo']['labels'] ?? [] as $lbl) {
            $all_labels[$lbl['mainId']] = $lbl;
        }
        foreach ($resp['nodes'] ?? [] as $n) {
            $all_nodes[$n['id']] = $n;
        }

        $version   = $resp['toVersion'] ?? $version;
        $truncated = $resp['truncated'] ?? false;
    } while ($truncated);

    return [$auth, $all_nodes, $all_labels, $version];
}

// ─── Node / ID helpers ───────────────────────────────────────────────────────

function keep_node_id(): string
{
    return sprintf('%x.%016x', (int)(microtime(true) * 1000), random_int(0, PHP_INT_MAX));
}

function keep_label_id(): string
{
    $chars = 'abcdefghijklmnopqrstuvwxyz0123456789';
    $rand  = '';
    for ($i = 0; $i < 12; $i++) $rand .= $chars[random_int(0, 35)];
    return sprintf('tag.%s.%x', $rand, (int)(microtime(true) * 1000));
}

function keep_session_id(): string
{
    return sprintf('s--%d--%d', (int)(microtime(true) * 1000), random_int(1000000000, 9999999999));
}

function keep_ts(?float $t = null): string
{
    if ($t === null) $t = microtime(true);
    $sec  = (int)$t;
    $usec = (int)(($t - $sec) * 1_000_000);
    return gmdate('Y-m-d\TH:i:s', $sec) . '.' . sprintf('%06d', $usec) . 'Z';
}

function keep_zero_ts(): string { return '1970-01-01T00:00:00.000000Z'; }

// ─── Node builders ───────────────────────────────────────────────────────────

function keep_make_ts_block(?float $t = null): array
{
    $ts = keep_ts($t);
    return ['kind' => 'notes#timestamps', 'created' => $ts, 'updated' => $ts, 'userEdited' => $ts];
}

function keep_make_settings(): array
{
    return ['newListItemPlacement' => 'BOTTOM', 'graveyardState' => 'COLLAPSED', 'checkedListItemsPolicy' => 'GRAVEYARD'];
}

function keep_make_note(string $id, string $title = '', string $type = 'NOTE'): array
{
    return [
        'id'               => $id,
        'kind'             => 'notes#node',
        'type'             => $type,
        'parentId'         => 'root',
        'sortValue'        => random_int(1000000000, 9999999999),
        'text'             => '',
        'timestamps'       => keep_make_ts_block(),
        'nodeSettings'     => keep_make_settings(),
        'annotationsGroup' => ['kind' => 'notes#annotationsGroup'],
        'color'            => 'DEFAULT',
        'isArchived'       => false,
        'isPinned'         => false,
        'title'            => $title,
        'labelIds'         => [],
        'collaborators'    => [],
    ];
}

function keep_make_item(string $id, string $parent_id, string $text, bool $checked = false, int $sort = 0): array
{
    return [
        'id'               => $id,
        'kind'             => 'notes#node',
        'type'             => 'LIST_ITEM',
        'parentId'         => $parent_id,
        'sortValue'        => $sort ?: random_int(1000000000, 9999999999),
        'text'             => $text,
        'checked'          => $checked,
        'superListItemId'  => null,
        'parentServerId'   => null,
        'timestamps'       => keep_make_ts_block(),
        'nodeSettings'     => keep_make_settings(),
        'annotationsGroup' => ['kind' => 'notes#annotationsGroup'],
    ];
}

function keep_make_label(string $id, string $name): array
{
    $ts = keep_ts();
    return [
        'mainId'      => $id,
        'name'        => $name,
        'timestamps'  => ['kind' => 'notes#timestamps', 'created' => $ts, 'updated' => $ts, 'userEdited' => $ts],
        'lastMerged'  => keep_zero_ts(),
    ];
}

// ─── Node state helpers ───────────────────────────────────────────────────────

function keep_is_deleted(array $node): bool
{
    $d = $node['timestamps']['deleted'] ?? null;
    return $d !== null && $d > '1970-01-01T00:00:00.000001Z';
}

function keep_is_trashed(array $node): bool
{
    $t = $node['timestamps']['trashed'] ?? null;
    return $t !== null && $t > '1970-01-01T00:00:00.000001Z';
}

function keep_touch(array &$node, bool $user_edited = true): void
{
    $ts = keep_ts();
    $node['timestamps']['updated'] = $ts;
    if ($user_edited) $node['timestamps']['userEdited'] = $ts;
}

function keep_organize(array $all_nodes): array
{
    $top = [];
    $children = [];
    foreach ($all_nodes as $id => $n) {
        $pid = $n['parentId'] ?? null;
        if ($pid === 'root') {
            $top[$id] = $n;
        } elseif ($pid !== null) {
            $children[$pid][] = $n;
        }
    }
    return [$top, $children];
}

function keep_note_text(array $note, array $children): string
{
    if ($note['type'] === 'NOTE') {
        foreach ($children as $c) {
            if ($c['type'] === 'LIST_ITEM') return $c['text'] ?? '';
        }
        return $note['text'] ?? '';
    }
    $items = keep_sorted_items($children);
    $lines = [];
    foreach ($items as $c) {
        $lines[] = (($c['checked'] ?? false) ? '☑' : '☐') . ' ' . ($c['text'] ?? '');
    }
    return implode("\n", $lines);
}

function keep_sorted_items(array $children): array
{
    $items = array_values(array_filter($children, fn($c) => $c['type'] === 'LIST_ITEM'));
    usort($items, fn($a, $b) => ($b['sortValue'] ?? 0) <=> ($a['sortValue'] ?? 0));
    return $items;
}

function keep_active_label_ids(array $note): array
{
    $ids = [];
    foreach ($note['labelIds'] ?? [] as $lref) {
        if (($lref['deleted'] ?? '') <= '1970-01-01T00:00:00.000001Z') {
            $ids[] = $lref['labelId'];
        }
    }
    return $ids;
}

function keep_add_label(array &$note, string $lid): void
{
    foreach ($note['labelIds'] as &$lref) {
        if ($lref['labelId'] === $lid) { $lref['deleted'] = keep_zero_ts(); return; }
    }
    $note['labelIds'][] = ['labelId' => $lid, 'deleted' => keep_zero_ts()];
}

function keep_remove_label(array &$note, string $lid): void
{
    foreach ($note['labelIds'] as &$lref) {
        if ($lref['labelId'] === $lid) { $lref['deleted'] = keep_ts(); return; }
    }
}

function keep_find_or_create_mcp_label(array $labels_map): array
{
    foreach ($labels_map as $lid => $lbl) {
        if ($lbl['name'] === KEEP_MCP_LABEL) return [$lid, null];
    }
    $lid = keep_label_id();
    return [$lid, keep_make_label($lid, KEEP_MCP_LABEL)];
}

// ─── Serialization ───────────────────────────────────────────────────────────

function keep_ser_label(array $lbl): array
{
    return ['id' => $lbl['mainId'], 'name' => $lbl['name']];
}

function keep_ser_item(array $item): array
{
    return [
        'id'             => $item['id'],
        'text'           => $item['text'] ?? '',
        'checked'        => $item['checked'] ?? false,
        'parent_item_id' => $item['superListItemId'] ?: null,
    ];
}

function keep_ser_note(array $note, array $children, array $labels_map): array
{
    $ts = $note['timestamps'] ?? [];

    $note_labels = [];
    foreach (keep_active_label_ids($note) as $lid) {
        if (isset($labels_map[$lid])) $note_labels[] = keep_ser_label($labels_map[$lid]);
    }

    $collabs = [];
    foreach ($note['roleInfo'] ?? [] as $r) {
        if (isset($r['email'])) $collabs[] = $r['email'];
    }
    foreach ($note['shareRequests'] ?? [] as $r) {
        if (($r['type'] ?? '') === 'WR' && !in_array($r['email'] ?? '', $collabs)) {
            $collabs[] = $r['email'];
        }
    }

    $media = [];
    foreach ($children as $c) {
        if ($c['type'] === 'BLOB') $media[] = ['blob_id' => $c['id'], 'type' => null];
    }

    $out = [
        'id'            => $note['id'],
        'title'         => $note['title'] ?? '',
        'text'          => keep_note_text($note, $children),
        'type'          => strtolower($note['type'] ?? 'note'),
        'pinned'        => $note['isPinned'] ?? false,
        'archived'      => $note['isArchived'] ?? false,
        'trashed'       => keep_is_trashed($note),
        'color'         => $note['color'] ?? 'DEFAULT',
        'created'       => $ts['created'] ?? null,
        'updated'       => $ts['updated'] ?? null,
        'labels'        => $note_labels,
        'collaborators' => $collabs,
        'media'         => $media,
    ];

    if ($note['type'] === 'LIST') {
        $out['items'] = array_map('keep_ser_item', keep_sorted_items($children));
    }

    return $out;
}

// ─── Tools ───────────────────────────────────────────────────────────────────

function tool_find(array $p): string
{
    [$auth, $all_nodes, $labels_map] = keep_client();
    [$top, $ch] = keep_organize($all_nodes);

    $query    = $p['query'] ?? '';
    $cs       = $p['case_sensitive'] ?? false;
    $labels   = $p['labels'] ?? null;
    $colors   = $p['colors'] ?? null;
    $pinned   = isset($p['pinned']) ? (bool)$p['pinned'] : null;
    $archived = isset($p['archived']) ? (bool)$p['archived'] : false;
    $trashed  = isset($p['trashed'])  ? (bool)$p['trashed']  : false;
    $limit    = isset($p['limit']) ? max(0, (int)$p['limit']) : null;

    $results = [];
    foreach ($top as $note) {
        if (keep_is_deleted($note)) continue;
        if (keep_is_trashed($note) !== $trashed)   continue;
        if ($archived !== null && ($note['isArchived'] ?? false) !== $archived) continue;

        $children = $ch[$note['id']] ?? [];

        if ($query !== '') {
            $title = $note['title'] ?? '';
            $text  = keep_note_text($note, $children);
            if (!$cs) { $title = strtolower($title); $text = strtolower($text); $query_cmp = strtolower($query); }
            else       { $query_cmp = $query; }
            if (strpos($title, $query_cmp) === false && strpos($text, $query_cmp) === false) continue;
        }

        if ($labels !== null) {
            $note_lids = keep_active_label_ids($note);
            if (empty($labels)) { if (!empty($note_lids)) continue; }
            else {
                $found = false;
                foreach ($labels as $fl) { if (in_array($fl, $note_lids)) { $found = true; break; } }
                if (!$found) continue;
            }
        }

        if ($colors !== null && !in_array($note['color'] ?? 'DEFAULT', array_map('strtoupper', $colors))) continue;
        if ($pinned !== null && ($note['isPinned'] ?? false) !== $pinned) continue;

        $results[] = keep_ser_note($note, $children, $labels_map);
        if ($limit !== null && count($results) >= $limit) break;
    }

    return json_encode($results);
}

function tool_get_note(array $p): string
{
    [$auth, $all_nodes, $labels_map] = keep_client();
    [$top, $ch] = keep_organize($all_nodes);
    $id = $p['note_id'] ?? '';
    if (!isset($top[$id])) throw new RuntimeException("Note $id not found");
    return json_encode(keep_ser_note($top[$id], $ch[$id] ?? [], $labels_map));
}

function tool_create_note(array $p): string
{
    [$auth, $all_nodes, $labels_map, $ver] = keep_client();

    $nid  = keep_node_id();
    $note = keep_make_note($nid, $p['title'] ?? '');

    $sync_nodes = [$note];
    $text_child = null;

    if (($p['text'] ?? '') !== '') {
        $iid        = keep_node_id();
        $text_child = keep_make_item($iid, $nid, $p['text']);
        $sync_nodes[] = $text_child;
    }

    [$mcp_lid, $new_lbl] = keep_find_or_create_mcp_label($labels_map);
    keep_add_label($note, $mcp_lid);
    $sync_nodes[0] = $note;

    keep_sync($auth, $sync_nodes, $new_lbl ? [$new_lbl] : null, $ver);

    if ($new_lbl) $labels_map[$mcp_lid] = $new_lbl;
    $children = $text_child ? [$text_child] : [];

    return json_encode(keep_ser_note($note, $children, $labels_map));
}

function tool_create_list(array $p): string
{
    [$auth, $all_nodes, $labels_map, $ver] = keep_client();

    $nid  = keep_node_id();
    $note = keep_make_note($nid, $p['title'] ?? '', 'LIST');

    $sync_nodes = [$note];
    $item_nodes = [];
    $sort       = random_int(1000000000, 9999999999);

    foreach ($p['items'] ?? [] as $item) {
        $iid  = keep_node_id();
        $node = keep_make_item($iid, $nid, $item['text'] ?? '', (bool)($item['checked'] ?? false), $sort);
        $sort -= 10000;
        $sync_nodes[] = $node;
        $item_nodes[] = $node;
    }

    [$mcp_lid, $new_lbl] = keep_find_or_create_mcp_label($labels_map);
    keep_add_label($note, $mcp_lid);
    $sync_nodes[0] = $note;

    keep_sync($auth, $sync_nodes, $new_lbl ? [$new_lbl] : null, $ver);

    if ($new_lbl) $labels_map[$mcp_lid] = $new_lbl;
    return json_encode(keep_ser_note($note, $item_nodes, $labels_map));
}

function tool_add_list_item(array $p): string
{
    [$auth, $all_nodes, , $ver] = keep_client();
    [$top] = keep_organize($all_nodes);

    $nid = $p['note_id'] ?? '';
    if (!isset($top[$nid])) throw new RuntimeException("Note $nid not found");
    $note = $top[$nid];
    if ($note['type'] !== 'LIST') throw new RuntimeException("Note $nid is not a list");

    $min_sort = 1000000000;
    foreach ($all_nodes as $n) {
        if ($n['parentId'] === $nid && $n['type'] === 'LIST_ITEM') {
            $min_sort = min($min_sort, (int)($n['sortValue'] ?? $min_sort));
        }
    }

    $iid  = keep_node_id();
    $item = keep_make_item($iid, $nid, $p['text'] ?? '', (bool)($p['checked'] ?? false), $min_sort - 10000);
    $item['parentServerId'] = $note['serverId'] ?? null;

    keep_touch($note);
    keep_sync($auth, [$note, $item], null, $ver);

    return json_encode(['note_id' => $nid, 'item_id' => $iid]);
}

function tool_update_list_item(array $p): string
{
    [$auth, $all_nodes, $labels_map, $ver] = keep_client();
    [$top, $ch] = keep_organize($all_nodes);

    $nid = $p['note_id'] ?? '';
    $iid = $p['item_id'] ?? '';
    if (!isset($top[$nid]))       throw new RuntimeException("Note $nid not found");
    if (!isset($all_nodes[$iid])) throw new RuntimeException("Item $iid not found");

    $note = $top[$nid];
    $item = $all_nodes[$iid];
    if ($note['type'] !== 'LIST')  throw new RuntimeException("Note $nid is not a list");
    if ($item['parentId'] !== $nid) throw new RuntimeException("Item $iid not in note $nid");

    if (isset($p['text']))    $item['text']    = $p['text'];
    if (isset($p['checked'])) $item['checked'] = (bool)$p['checked'];
    keep_touch($item);
    keep_touch($note);

    keep_sync($auth, [$note, $item], null, $ver);

    $children = $ch[$nid] ?? [];
    foreach ($children as &$c) { if ($c['id'] === $iid) { $c = $item; break; } }
    return json_encode(keep_ser_note($note, $children, $labels_map));
}

function tool_delete_list_item(array $p): string
{
    [$auth, $all_nodes, , $ver] = keep_client();
    [$top] = keep_organize($all_nodes);

    $nid = $p['note_id'] ?? '';
    $iid = $p['item_id'] ?? '';
    if (!isset($top[$nid]))       throw new RuntimeException("Note $nid not found");
    if (!isset($all_nodes[$iid])) throw new RuntimeException("Item $iid not found");

    $note = $top[$nid];
    $item = $all_nodes[$iid];
    if ($note['type'] !== 'LIST')   throw new RuntimeException("Note $nid is not a list");
    if ($item['parentId'] !== $nid) throw new RuntimeException("Item $iid not in note $nid");

    $item['timestamps']['deleted'] = keep_ts();
    keep_touch($item, false);
    keep_touch($note);
    keep_sync($auth, [$note, $item], null, $ver);

    return json_encode(['message' => "List item $iid marked for deletion"]);
}

function tool_update_note(array $p): string
{
    [$auth, $all_nodes, $labels_map, $ver] = keep_client();
    [$top, $ch] = keep_organize($all_nodes);

    $nid = $p['note_id'] ?? '';
    if (!isset($top[$nid])) throw new RuntimeException("Note $nid not found");

    $note     = $top[$nid];
    $children = $ch[$nid] ?? [];

    if (isset($p['text']) && $note['type'] === 'LIST') {
        throw new RuntimeException("Cannot replace checklist text: use the checklist item tools");
    }

    $to_sync    = [];
    $note_dirty = false;

    if (isset($p['title'])) {
        $note['title'] = $p['title'];
        $note_dirty    = true;
    }

    if (isset($p['text'])) {
        $text_idx = null;
        foreach ($children as $idx => $c) {
            if ($c['type'] === 'LIST_ITEM') { $text_idx = $idx; break; }
        }
        if ($text_idx !== null) {
            $children[$text_idx]['text'] = $p['text'];
            keep_touch($children[$text_idx]);
            $to_sync[] = $children[$text_idx];
        } else {
            $iid        = keep_node_id();
            $new_child  = keep_make_item($iid, $nid, $p['text']);
            $children[] = $new_child;
            $to_sync[]  = $new_child;
        }
        $note_dirty = true;
    }

    if ($note_dirty) {
        keep_touch($note);
        $to_sync[] = $note;
    }

    if (!empty($to_sync)) keep_sync($auth, $to_sync, null, $ver);

    return json_encode(keep_ser_note($note, $children, $labels_map));
}

function tool_set_note_color(array $p): string
{
    [$auth, $all_nodes, $labels_map, $ver] = keep_client();
    [$top, $ch] = keep_organize($all_nodes);

    $nid   = $p['note_id'] ?? '';
    $color = strtoupper($p['color'] ?? '');
    $valid = ['DEFAULT','RED','ORANGE','YELLOW','GREEN','TEAL','BLUE','CERULEAN','PURPLE','PINK','BROWN','GRAY'];
    if (!in_array($color, $valid, true)) throw new RuntimeException("Invalid color '$color'");
    if (!isset($top[$nid])) throw new RuntimeException("Note $nid not found");

    $note          = $top[$nid];
    $note['color'] = $color;
    keep_touch($note);
    keep_sync($auth, [$note], null, $ver);

    return json_encode(keep_ser_note($note, $ch[$nid] ?? [], $labels_map));
}

function tool_pin_note(array $p): string
{
    [$auth, $all_nodes, $labels_map, $ver] = keep_client();
    [$top, $ch] = keep_organize($all_nodes);

    $nid = $p['note_id'] ?? '';
    if (!isset($top[$nid])) throw new RuntimeException("Note $nid not found");

    $note             = $top[$nid];
    $note['isPinned'] = (bool)($p['pinned'] ?? true);
    keep_touch($note);
    keep_sync($auth, [$note], null, $ver);

    return json_encode(keep_ser_note($note, $ch[$nid] ?? [], $labels_map));
}

function tool_archive_note(array $p): string
{
    [$auth, $all_nodes, $labels_map, $ver] = keep_client();
    [$top, $ch] = keep_organize($all_nodes);

    $nid = $p['note_id'] ?? '';
    if (!isset($top[$nid])) throw new RuntimeException("Note $nid not found");

    $note               = $top[$nid];
    $note['isArchived'] = (bool)($p['archived'] ?? true);
    keep_touch($note);
    keep_sync($auth, [$note], null, $ver);

    return json_encode(keep_ser_note($note, $ch[$nid] ?? [], $labels_map));
}

function tool_trash_note(array $p): string
{
    [$auth, $all_nodes, $labels_map, $ver] = keep_client();
    [$top, $ch] = keep_organize($all_nodes);

    $nid = $p['note_id'] ?? '';
    if (!isset($top[$nid])) throw new RuntimeException("Note $nid not found");

    $note = $top[$nid];
    $note['timestamps']['trashed'] = keep_ts();
    keep_touch($note, false);
    keep_sync($auth, [$note], null, $ver);

    return json_encode(keep_ser_note($note, $ch[$nid] ?? [], $labels_map));
}

function tool_restore_note(array $p): string
{
    [$auth, $all_nodes, $labels_map, $ver] = keep_client();
    [$top, $ch] = keep_organize($all_nodes);

    $nid = $p['note_id'] ?? '';
    if (!isset($top[$nid])) throw new RuntimeException("Note $nid not found");

    $note = $top[$nid];
    $note['timestamps']['trashed'] = keep_zero_ts();
    unset($note['timestamps']['deleted']);
    keep_touch($note, false);
    keep_sync($auth, [$note], null, $ver);

    return json_encode(keep_ser_note($note, $ch[$nid] ?? [], $labels_map));
}

function tool_delete_note(array $p): string
{
    [$auth, $all_nodes, , $ver] = keep_client();
    [$top] = keep_organize($all_nodes);

    $nid = $p['note_id'] ?? '';
    if (!isset($top[$nid])) throw new RuntimeException("Note $nid not found");

    $note = $top[$nid];
    $note['timestamps']['deleted'] = keep_ts();
    keep_touch($note, false);
    keep_sync($auth, [$note], null, $ver);

    return json_encode(['message' => "Note $nid marked for deletion"]);
}

function tool_list_labels(array $p): string
{
    [, , $labels_map] = keep_client();
    $result = [];
    foreach ($labels_map as $lbl) {
        if (!keep_is_deleted($lbl)) $result[] = keep_ser_label($lbl);
    }
    return json_encode($result);
}

function tool_create_label(array $p): string
{
    [$auth, , $labels_map, $ver] = keep_client();
    $name = $p['name'] ?? '';
    foreach ($labels_map as $lbl) {
        if (strtolower($lbl['name']) === strtolower($name)) throw new RuntimeException("Label '$name' already exists");
    }
    $lid = keep_label_id();
    $lbl = keep_make_label($lid, $name);
    keep_sync($auth, [], [$lbl], $ver);
    return json_encode(keep_ser_label($lbl));
}

function tool_delete_label(array $p): string
{
    [$auth, , $labels_map, $ver] = keep_client();
    $lid = $p['label_id'] ?? '';
    if (!isset($labels_map[$lid])) throw new RuntimeException("Label $lid not found");
    $lbl = $labels_map[$lid];
    $lbl['timestamps']['deleted'] = keep_ts();
    keep_sync($auth, [], [$lbl], $ver);
    return json_encode(['message' => "Label $lid marked for deletion"]);
}

function tool_add_label_to_note(array $p): string
{
    [$auth, $all_nodes, $labels_map, $ver] = keep_client();
    [$top, $ch] = keep_organize($all_nodes);

    $nid = $p['note_id'] ?? '';
    $lid = $p['label_id'] ?? '';
    if (!isset($top[$nid]))       throw new RuntimeException("Note $nid not found");
    if (!isset($labels_map[$lid])) throw new RuntimeException("Label $lid not found");

    $note = $top[$nid];
    keep_add_label($note, $lid);
    keep_touch($note);
    keep_sync($auth, [$note], null, $ver);

    return json_encode(keep_ser_note($note, $ch[$nid] ?? [], $labels_map));
}

function tool_remove_label_from_note(array $p): string
{
    [$auth, $all_nodes, $labels_map, $ver] = keep_client();
    [$top, $ch] = keep_organize($all_nodes);

    $nid = $p['note_id'] ?? '';
    $lid = $p['label_id'] ?? '';
    if (!isset($top[$nid]))        throw new RuntimeException("Note $nid not found");
    if (!isset($labels_map[$lid])) throw new RuntimeException("Label $lid not found");

    $note = $top[$nid];
    keep_remove_label($note, $lid);
    keep_touch($note);
    keep_sync($auth, [$note], null, $ver);

    return json_encode(keep_ser_note($note, $ch[$nid] ?? [], $labels_map));
}

function tool_list_note_collaborators(array $p): string
{
    [, $all_nodes] = keep_client();
    [$top]         = keep_organize($all_nodes);

    $nid = $p['note_id'] ?? '';
    if (!isset($top[$nid])) throw new RuntimeException("Note $nid not found");

    $note = $top[$nid];
    $res  = [];
    foreach ($note['roleInfo'] ?? [] as $r) { if (isset($r['email'])) $res[] = $r['email']; }
    return json_encode($res);
}

function tool_add_note_collaborator(array $p): string
{
    [$auth, $all_nodes, $labels_map, $ver] = keep_client();
    [$top, $ch] = keep_organize($all_nodes);

    $nid   = $p['note_id'] ?? '';
    $email = $p['email']   ?? '';
    if (!isset($top[$nid])) throw new RuntimeException("Note $nid not found");

    $note = $top[$nid];
    if (!isset($note['shareRequests'])) $note['shareRequests'] = [];
    $found = false;
    foreach ($note['shareRequests'] as &$r) {
        if ($r['email'] === $email) { $r['type'] = 'WR'; $found = true; break; }
    }
    unset($r);
    if (!$found) $note['shareRequests'][] = ['email' => $email, 'type' => 'WR'];
    keep_touch($note);
    keep_sync($auth, [$note], null, $ver);

    return json_encode(keep_ser_note($note, $ch[$nid] ?? [], $labels_map));
}

function tool_remove_note_collaborator(array $p): string
{
    [$auth, $all_nodes, $labels_map, $ver] = keep_client();
    [$top, $ch] = keep_organize($all_nodes);

    $nid   = $p['note_id'] ?? '';
    $email = $p['email']   ?? '';
    if (!isset($top[$nid])) throw new RuntimeException("Note $nid not found");

    $note = $top[$nid];
    if (!isset($note['shareRequests'])) $note['shareRequests'] = [];
    $note['shareRequests'][] = ['email' => $email, 'type' => 'RM'];
    keep_touch($note);
    keep_sync($auth, [$note], null, $ver);

    return json_encode(keep_ser_note($note, $ch[$nid] ?? [], $labels_map));
}

// ─── MCP dispatch ─────────────────────────────────────────────────────────────

function keep_mcp_dispatch(array $msg): array
{
    $id     = $msg['id'] ?? null;
    $method = $msg['method'] ?? '';
    $params = $msg['params'] ?? [];

    try {
        if ($method === 'tools/list') {
            return ['jsonrpc' => '2.0', 'id' => $id, 'result' => ['tools' => keep_mcp_tools()]];
        }

        if ($method === 'tools/call') {
            $name   = $params['name'] ?? '';
            $args   = $params['arguments'] ?? [];
            $result = keep_call_tool($name, $args);
            return ['jsonrpc' => '2.0', 'id' => $id, 'result' => ['content' => [['type' => 'text', 'text' => $result]]]];
        }

        return ['jsonrpc' => '2.0', 'id' => $id, 'error' => ['code' => -32601, 'message' => "Method not found: $method"]];

    } catch (Throwable $e) {
        return ['jsonrpc' => '2.0', 'id' => $id, 'result' => ['content' => [['type' => 'text', 'text' => $e->getMessage()]], 'isError' => true]];
    }
}

function keep_call_tool(string $name, array $args): string
{
    $map = [
        'find'                    => 'tool_find',
        'get_note'                => 'tool_get_note',
        'create_note'             => 'tool_create_note',
        'create_list'             => 'tool_create_list',
        'add_list_item'           => 'tool_add_list_item',
        'update_list_item'        => 'tool_update_list_item',
        'delete_list_item'        => 'tool_delete_list_item',
        'update_note'             => 'tool_update_note',
        'set_note_color'          => 'tool_set_note_color',
        'pin_note'                => 'tool_pin_note',
        'archive_note'            => 'tool_archive_note',
        'trash_note'              => 'tool_trash_note',
        'restore_note'            => 'tool_restore_note',
        'delete_note'             => 'tool_delete_note',
        'list_labels'             => 'tool_list_labels',
        'create_label'            => 'tool_create_label',
        'delete_label'            => 'tool_delete_label',
        'add_label_to_note'       => 'tool_add_label_to_note',
        'remove_label_from_note'  => 'tool_remove_label_from_note',
        'list_note_collaborators' => 'tool_list_note_collaborators',
        'add_note_collaborator'   => 'tool_add_note_collaborator',
        'remove_note_collaborator' => 'tool_remove_note_collaborator',
    ];
    if (!isset($map[$name])) throw new RuntimeException("Unknown tool: $name");
    return ($map[$name])($args);
}

function keep_mcp_tools(): array
{
    $str  = ['type' => 'string'];
    $bool = ['type' => 'boolean'];
    $int  = ['type' => 'integer'];
    $strA = ['type' => 'array', 'items' => $str];

    return [
        ['name' => 'find', 'description' => 'Find notes using text and optional filters. query matches title and text. labels should be label IDs. colors: DEFAULT, RED, ORANGE, YELLOW, GREEN, TEAL, BLUE, CERULEAN, PURPLE, PINK, BROWN, GRAY. limit caps results.',
            'inputSchema' => ['type' => 'object', 'properties' => ['query' => $str + ['default' => ''], 'labels' => $strA, 'colors' => $strA, 'pinned' => $bool, 'archived' => $bool + ['default' => false], 'trashed' => $bool + ['default' => false], 'case_sensitive' => $bool + ['default' => false], 'limit' => $int]]],

        ['name' => 'get_note', 'description' => 'Get a note by ID.',
            'inputSchema' => ['type' => 'object', 'properties' => ['note_id' => $str], 'required' => ['note_id']]],

        ['name' => 'create_note', 'description' => 'Create a new note with title and text.',
            'inputSchema' => ['type' => 'object', 'properties' => ['title' => $str, 'text' => $str]]],

        ['name' => 'create_list', 'description' => 'Create a new checklist note. items: [{"text":"task","checked":false}].',
            'inputSchema' => ['type' => 'object', 'properties' => ['title' => $str, 'items' => ['type' => 'array', 'items' => ['type' => 'object', 'properties' => ['text' => $str, 'checked' => $bool]]]]]],

        ['name' => 'add_list_item', 'description' => 'Add an item to a checklist note.',
            'inputSchema' => ['type' => 'object', 'properties' => ['note_id' => $str, 'text' => $str, 'checked' => $bool + ['default' => false]], 'required' => ['note_id', 'text']]],

        ['name' => 'update_list_item', 'description' => 'Update checklist item text and/or checked state.',
            'inputSchema' => ['type' => 'object', 'properties' => ['note_id' => $str, 'item_id' => $str, 'text' => $str, 'checked' => $bool], 'required' => ['note_id', 'item_id']]],

        ['name' => 'delete_list_item', 'description' => 'Delete a checklist item.',
            'inputSchema' => ['type' => 'object', 'properties' => ['note_id' => $str, 'item_id' => $str], 'required' => ['note_id', 'item_id']]],

        ['name' => 'update_note', 'description' => "Update a note's title and/or text. For checklists, use item tools for text.",
            'inputSchema' => ['type' => 'object', 'properties' => ['note_id' => $str, 'title' => $str, 'text' => $str], 'required' => ['note_id']]],

        ['name' => 'set_note_color', 'description' => 'Set note color. Valid: DEFAULT, RED, ORANGE, YELLOW, GREEN, TEAL, BLUE, CERULEAN, PURPLE, PINK, BROWN, GRAY.',
            'inputSchema' => ['type' => 'object', 'properties' => ['note_id' => $str, 'color' => $str], 'required' => ['note_id', 'color']]],

        ['name' => 'pin_note', 'description' => 'Pin or unpin a note.',
            'inputSchema' => ['type' => 'object', 'properties' => ['note_id' => $str, 'pinned' => $bool + ['default' => true]], 'required' => ['note_id']]],

        ['name' => 'archive_note', 'description' => 'Archive or unarchive a note.',
            'inputSchema' => ['type' => 'object', 'properties' => ['note_id' => $str, 'archived' => $bool + ['default' => true]], 'required' => ['note_id']]],

        ['name' => 'trash_note', 'description' => 'Move a note to trash.',
            'inputSchema' => ['type' => 'object', 'properties' => ['note_id' => $str], 'required' => ['note_id']]],

        ['name' => 'restore_note', 'description' => 'Restore a trashed/deleted note.',
            'inputSchema' => ['type' => 'object', 'properties' => ['note_id' => $str], 'required' => ['note_id']]],

        ['name' => 'delete_note', 'description' => 'Permanently delete a note.',
            'inputSchema' => ['type' => 'object', 'properties' => ['note_id' => $str], 'required' => ['note_id']]],

        ['name' => 'list_labels', 'description' => 'List all labels.',
            'inputSchema' => ['type' => 'object', 'properties' => new stdClass()]],

        ['name' => 'create_label', 'description' => 'Create a label.',
            'inputSchema' => ['type' => 'object', 'properties' => ['name' => $str], 'required' => ['name']]],

        ['name' => 'delete_label', 'description' => 'Delete a label by ID.',
            'inputSchema' => ['type' => 'object', 'properties' => ['label_id' => $str], 'required' => ['label_id']]],

        ['name' => 'add_label_to_note', 'description' => 'Add a label to a note.',
            'inputSchema' => ['type' => 'object', 'properties' => ['note_id' => $str, 'label_id' => $str], 'required' => ['note_id', 'label_id']]],

        ['name' => 'remove_label_from_note', 'description' => 'Remove a label from a note.',
            'inputSchema' => ['type' => 'object', 'properties' => ['note_id' => $str, 'label_id' => $str], 'required' => ['note_id', 'label_id']]],

        ['name' => 'list_note_collaborators', 'description' => 'List collaborator emails for a note.',
            'inputSchema' => ['type' => 'object', 'properties' => ['note_id' => $str], 'required' => ['note_id']]],

        ['name' => 'add_note_collaborator', 'description' => 'Add a collaborator email to a note.',
            'inputSchema' => ['type' => 'object', 'properties' => ['note_id' => $str, 'email' => $str], 'required' => ['note_id', 'email']]],

        ['name' => 'remove_note_collaborator', 'description' => 'Remove a collaborator email from a note.',
            'inputSchema' => ['type' => 'object', 'properties' => ['note_id' => $str, 'email' => $str], 'required' => ['note_id', 'email']]],
    ];
}
