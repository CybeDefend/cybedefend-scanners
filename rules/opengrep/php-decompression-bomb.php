<?php
// Annotated test file for php-decompression-bomb. Deliberately vulnerable: do not run.

const MAX_BYTES = 10485760;

function upload_gz()
{
    $body = file_get_contents('php://input');
    // ruleid: php-decompression-bomb
    $data = gzdecode($body);
    return strlen($data);
}

function inflate_param()
{
    // ruleid: php-decompression-bomb
    return gzinflate(base64_decode($_POST['payload']));
}

function uncompress_zero($blob)
{
    // A max_length of 0 means no limit.
    // ruleid: php-decompression-bomb
    return gzuncompress($blob, 0);
}

function zlib_any($blob)
{
    // ruleid: php-decompression-bomb
    return @zlib_decode($blob);
}

function bz($blob)
{
    // ruleid: php-decompression-bomb
    return bzdecompress($blob);
}

function wrapper_read($name)
{
    // ruleid: php-decompression-bomb
    return file_get_contents("compress.zlib://" . $name);
}

function zip_extract_all($path, $dest)
{
    $zip = new ZipArchive();
    if ($zip->open($path) === true) {
        // ruleid: php-decompression-bomb
        $zip->extractTo($dest);
        $zip->close();
    }
}

function zip_member($path)
{
    $zip = new \ZipArchive();
    $zip->open($path);
    // ruleid: php-decompression-bomb
    return $zip->getFromName('manifest.json');
}

function zip_index($zip, $i)
{
    // ruleid: php-decompression-bomb
    return $zip->getFromIndex($i);
}

function phar_extract($path, $dest)
{
    $phar = new PharData($path);
    // ruleid: php-decompression-bomb
    $phar->extractTo($dest, null, true);
}

function zip_stream($zip, $name)
{
    $stream = $zip->getStream($name);
    // ruleid: php-decompression-bomb
    return stream_get_contents($stream);
}

function bounded_decode($body)
{
    // ok: php-decompression-bomb
    return gzdecode($body, MAX_BYTES);
}

function bounded_inflate($body)
{
    // ok: php-decompression-bomb
    return gzinflate($body, 1048576);
}

function bounded_member($zip)
{
    // ok: php-decompression-bomb
    return $zip->getFromName('manifest.json', MAX_BYTES);
}

function checked_extract($path, $dest)
{
    $zip = new ZipArchive();
    $zip->open($path);
    $total = 0;
    for ($i = 0; $i < $zip->numFiles; $i++) {
        $stat = $zip->statIndex($i);
        $total += $stat['size'];
        if ($stat['size'] > MAX_BYTES || $total > MAX_BYTES) {
            throw new RuntimeException('archive too large');
        }
    }
    // ok: php-decompression-bomb
    $zip->extractTo($dest);
}

function constant_blob()
{
    // ok: php-decompression-bomb
    return gzinflate("\xcbH\xcd\xc9\xc9\x07\x00");
}

function compress_only($data)
{
    // ok: php-decompression-bomb
    return gzencode($data);
}

function plain_read($path)
{
    // ok: php-decompression-bomb
    return file_get_contents($path);
}

// ---- Adversarial cases ----
function adv5_bomb1($f) {
  // ruleid: php-decompression-bomb
  $d = gzuncompress(file_get_contents('php://input')); }
function adv5_bomb2($f) {
  // ok: php-decompression-bomb
  $d = gzuncompress($payload, 1048576); }
