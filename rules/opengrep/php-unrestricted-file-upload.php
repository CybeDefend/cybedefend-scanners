<?php
// Annotated test file for php-unrestricted-file-upload. Deliberately vulnerable: do not run.

function upload_direct()
{
    $target = __DIR__ . '/uploads/' . basename($_FILES['doc']['name']);
    // ruleid: php-unrestricted-file-upload
    move_uploaded_file($_FILES['doc']['tmp_name'], $target);
}

function upload_inline()
{
    // ruleid: php-unrestricted-file-upload
    move_uploaded_file($_FILES["doc"]["tmp_name"], "uploads/" . $_FILES["doc"]["name"]);
}

function upload_client_type_only()
{
    $dest = 'uploads/' . $_FILES['avatar']['name'];
    // The Content-Type is sent by the client: it is not a check.
    if ($_FILES['avatar']['type'] == 'image/png' || $_FILES['avatar']['type'] == 'image/jpeg') {
        // ruleid: php-unrestricted-file-upload
        move_uploaded_file($_FILES['avatar']['tmp_name'], $dest);
    }
}

function upload_size_only()
{
    $file = $_FILES['attachment'];
    if ($file['size'] > 2000000) {
        die('too big');
    }
    // ruleid: php-unrestricted-file-upload
    move_uploaded_file($file['tmp_name'], UPLOAD_DIR . '/' . $file['name']);
}

function upload_client_extension_kept()
{
    $ext = pathinfo($_FILES['doc']['name'], PATHINFO_EXTENSION);
    $name = uniqid('doc_', true) . '.' . $ext;
    // ruleid: php-unrestricted-file-upload
    move_uploaded_file($_FILES['doc']['tmp_name'], '/var/www/html/files/' . $name);
}

function upload_lowercased_name()
{
    $name = strtolower(trim($_FILES['doc']['name']));
    // ruleid: php-unrestricted-file-upload
    move_uploaded_file($_FILES['doc']['tmp_name'], "files/$name");
}

class UploadController
{
    public function storeLaravel(Request $request)
    {
        $file = $request->file('photo');
        // ruleid: php-unrestricted-file-upload
        $file->move(public_path('uploads'), $file->getClientOriginalName());
    }

    public function storeAsClientName(Request $request)
    {
        $file = $request->file('photo');
        $name = time() . '.' . $file->getClientOriginalExtension();
        // ruleid: php-unrestricted-file-upload
        $file->storeAs('public/photos', $name);
    }

    public function storeValidated(Request $request)
    {
        $request->validate(['photo' => 'required|file|mimes:jpg,png|max:2048']);
        $file = $request->file('photo');
        // ok: php-unrestricted-file-upload
        $file->storeAs('photos', $file->getClientOriginalName());
    }

    public function storeGeneratedName(Request $request)
    {
        // ok: php-unrestricted-file-upload
        $path = $request->file('photo')->store('photos');
        // ok: php-unrestricted-file-upload
        $request->file('photo')->storeAs('photos', $request->file('photo')->hashName());
    }

    public function storeGuessed(Request $request)
    {
        $file = $request->file('photo');
        $ext = $file->guessExtension();
        // ok: php-unrestricted-file-upload
        $file->move($this->dir, bin2hex(random_bytes(8)) . '.' . $ext);
    }

    public function psr7(UploadedFileInterface $upload)
    {
        // ruleid: php-unrestricted-file-upload
        $upload->moveTo('/srv/www/media/' . $upload->getClientFilename());
    }
}

function upload_extension_allowlist()
{
    $ext = strtolower(pathinfo($_FILES['doc']['name'], PATHINFO_EXTENSION));
    if (!in_array($ext, ['jpg', 'png', 'pdf'], true)) {
        die('type not allowed');
    }
    // ok: php-unrestricted-file-upload
    move_uploaded_file($_FILES['doc']['tmp_name'], 'uploads/' . basename($_FILES['doc']['name']));
}

function upload_extension_allowlist_positive()
{
    $name = $_FILES['doc']['name'];
    $ext = strtolower(pathinfo($name, PATHINFO_EXTENSION));
    if (in_array($ext, ALLOWED_EXTENSIONS, true) && $_FILES['doc']['size'] < 100000) {
        // ok: php-unrestricted-file-upload
        move_uploaded_file($_FILES['doc']['tmp_name'], 'uploads/' . $name);
    }
}

function upload_regex_check()
{
    $name = $_FILES['doc']['name'];
    if (!preg_match('/\.(jpe?g|png)$/i', $name)) {
        return false;
    }
    // ok: php-unrestricted-file-upload
    return move_uploaded_file($_FILES['doc']['tmp_name'], 'uploads/' . $name);
}

function upload_content_check()
{
    $info = getimagesize($_FILES['img']['tmp_name']);
    if ($info === false) {
        die();
    }
    // ok: php-unrestricted-file-upload
    move_uploaded_file($_FILES['img']['tmp_name'], 'img/' . $_FILES['img']['name']);
}

function upload_finfo_check()
{
    $finfo = new finfo(FILEINFO_MIME_TYPE);
    $mime = $finfo->file($_FILES['img']['tmp_name']);
    // ok: php-unrestricted-file-upload
    move_uploaded_file($_FILES['img']['tmp_name'], 'img/' . $_FILES['img']['name']);
}

function upload_generated_name()
{
    // ok: php-unrestricted-file-upload
    move_uploaded_file($_FILES['img']['tmp_name'], '/data/uploads/' . bin2hex(random_bytes(16)) . '.png');
}

function upload_hashed_name()
{
    $name = sha1($_FILES['img']['name'] . microtime()) . '.dat';
    // ok: php-unrestricted-file-upload
    move_uploaded_file($_FILES['img']['tmp_name'], '/data/uploads/' . $name);
}

function upload_own_validator()
{
    if (!is_allowed_extension($_FILES['doc']['name'])) {
        die();
    }
    // ok: php-unrestricted-file-upload
    move_uploaded_file($_FILES['doc']['tmp_name'], 'uploads/' . $_FILES['doc']['name']);
}

function upload_wordpress()
{
    $check = wp_check_filetype($_FILES['doc']['name']);
    if (!$check['ext']) {
        wp_die('no');
    }
    // ok: php-unrestricted-file-upload
    move_uploaded_file($_FILES['doc']['tmp_name'], $dir . '/' . sanitize_file_name($_FILES['doc']['name']));
}

function upload_helper(array $file, string $dir)
{
    // The name comes from a parameter: cross-function flow, not followed.
    // todoruleid: php-unrestricted-file-upload
    move_uploaded_file($file['tmp_name'], $dir . '/' . $file['name']);
}

class Adv5BlueprintUploadController
{
    public function store($file, string $targetDir)
    {
        $filename = basename($file->getClientFilename());
        $this->assertSafeFilename($filename);
        $this->assertSafeExtension($filename);
        // ok: php-unrestricted-file-upload
        $file->moveTo($targetDir . '/' . $filename);
    }

    public function storeWithTimestampPrefix(int $employeeId)
    {
        $path = $this->dir . '/' . $employeeId . '_' . time() . '_' . $_FILES['doc_file']['name'];
        // A prefix does not change the extension the client chose.
        // ruleid: php-unrestricted-file-upload
        if (!move_uploaded_file($_FILES['doc_file']['tmp_name'], $path)) {
            return false;
        }
        return true;
    }
}

class Adv5BackupController
{
    public function uploadValidated(Request $request)
    {
        $validator = Validator::make($request->all(), ['file' => 'required|mimes:zip']);
        if ($validator->passes()) {
            $name = 'uploaded-' . $request->file('file')->getClientOriginalName();
            // ok: php-unrestricted-file-upload
            Storage::putFileAs('app/backups', $request->file('file'), $name);
        }
    }

    public function uploadSlugAndFixedExtension(Request $request)
    {
        // A slug holds no dot: the stored extension is the fixed one.
        $name = 'uploaded-' . Str::slug(pathinfo($request->file('file')->getClientOriginalName(), PATHINFO_FILENAME)) . '.zip';
        // ok: php-unrestricted-file-upload
        Storage::putFileAs('app/backups', $request->file('file'), $name);
    }

    public function uploadClientName(Request $request)
    {
        $name = $request->file('file')->getClientOriginalName();
        // ruleid: php-unrestricted-file-upload
        Storage::putFileAs('app/backups', $request->file('file'), $name);
    }
}

class Adv5UploadSongController
{
    public function __invoke(UploadSongRequest $request)
    {
        // The typed form request validates the file before this code runs.
        // ok: php-unrestricted-file-upload
        $file = $request->file->move(storage_path('tmp'), $request->file->getClientOriginalName());
    }

    public function plain(Request $request)
    {
        // ruleid: php-unrestricted-file-upload
        $file = $request->file('song')->move(storage_path('tmp'), $request->file('song')->getClientOriginalName());
    }
}
