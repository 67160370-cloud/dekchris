<?php
require __DIR__ . '/config_mysqli.php';

$email = '67160370@go.buu.ac.th';
$name  = 'Wichit Suwattanakron';
$plain = '67160370_C'; // เปลี่ยนตามต้องการ

$hash = password_hash($plain, PASSWORD_DEFAULT);

$stmt = $mysqli->prepare('INSERT INTO users (email, display_name, password_hash) VALUES (?, ?, ?)');
$stmt->bind_param('sss', $email, $name, $hash);
$stmt->execute();
$stmt->close();

echo "Created user: $email with password: $plain\n";
