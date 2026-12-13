<?php
declare(strict_types=1);
require_once __DIR__ . '/../src/users.php';
require_once __DIR__ . '/../src/csrf.php';
session_start();

$error = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!csrf_verify()) {
        http_response_code(403);
        exit('Invalid CSRF token');
    }

    $username = trim((string)($_POST['username'] ?? ''));
    $password = (string)($_POST['password'] ?? '');

    if ($username === '' || $password === '') {
        http_response_code(400);
        $error = 'Username and password are required.';
    } elseif (user_find($username) !== null) {
        http_response_code(409);
        $error = 'Username already taken.';
    } elseif (user_create($username, $password)) {  // hashes inside
        header('Location: login.php');
        exit;
    } else {
        http_response_code(500);
        $error = 'Could not create user.';
    }
}
?>
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Register</title></head>
<body>
  <h1>Register</h1>
  <?php if ($error !== ''): ?>
    <p><?= htmlspecialchars($error) ?></p>
  <?php endif; ?>
  <form method="post" action="register.php">
    <?= csrf_field() ?>
    <label>Username <input name="username" required></label><br>
    <label>Password <input type="password" name="password" required></label><br>
    <button type="submit">Register</button>
  </form>
</body></html>
