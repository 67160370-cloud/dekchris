<?php
error_reporting(E_ALL);
ini_set('display_errors', 1);

session_start();
require_once "config_mysqli.php";

// ✅ ตรวจชื่อ connection จาก config
if (!isset($conn)) {
    if (isset($mysqli)) {
        $conn = $mysqli;
    } elseif (isset($con)) {
        $conn = $con;
    } else {
        die("❌ ไม่พบตัวแปรเชื่อมต่อฐานข้อมูลใน config_mysqli.php");
    }
}

if (empty($_SESSION['csrf_token'])) {
  $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

function e($str) {
  return htmlspecialchars($str ?? "", ENT_QUOTES, "UTF-8");
}

$errors = [];
$success = "";
$field_errors = [];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
  if (empty($_POST['csrf_token']) || !hash_equals($_SESSION['csrf_token'], $_POST['csrf_token'])) {
    $errors[] = "CSRF token ไม่ถูกต้อง กรุณารีเฟรชหน้าแล้วลองอีกครั้ง";
  }

  $email     = trim($_POST['email'] ?? "");
  $password  = $_POST['password'] ?? "";
  $full_name = trim($_POST['name'] ?? "");

  // ตรวจข้อมูล
  if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
    $field_errors['email'] = "รูปแบบอีเมลไม่ถูกต้อง";
  }
  if (strlen($password) < 8) {
    $field_errors['password'] = "รหัสผ่านต้องมีอย่างน้อย 8 ตัวอักษร";
  }
  if ($full_name === "" || mb_strlen($full_name) > 190) {
    $field_errors['name'] = "กรุณากรอกชื่อที่แสดงให้ถูกต้อง";
  }

  if (empty($field_errors)) {
    // ✅ ตรวจอีเมลซ้ำ
    $stmt = $conn->prepare("SELECT id FROM users WHERE email=? LIMIT 1");
    if ($stmt) {
      $stmt->bind_param("s", $email);
      $stmt->execute();
      $stmt->store_result();

      if ($stmt->num_rows > 0) {
        $field_errors['email'] = "อีเมลนี้ถูกใช้แล้ว";
      } else {
        // ✅ เข้ารหัสรหัสผ่าน
        $hashed = password_hash($password, PASSWORD_DEFAULT);

        // ✅ เพิ่มข้อมูลลงฐานข้อมูล
        $stmt_insert = $conn->prepare("INSERT INTO users (email, display_name, password_hash, created_at) VALUES (?, ?, ?, NOW())");
        if ($stmt_insert) {
          $stmt_insert->bind_param("sss", $email, $full_name, $hashed);
          if ($stmt_insert->execute()) {
            $success = "✅ สมัครสมาชิกสำเร็จ! <a href='login.php'>เข้าสู่ระบบ</a>";
          } else {
            $errors[] = "เกิดข้อผิดพลาดระหว่างบันทึกข้อมูล: " . $stmt_insert->error;
          }
          $stmt_insert->close();
        } else {
          $errors[] = "ไม่สามารถเตรียมคำสั่ง INSERT ได้: " . $conn->error;
        }
      }
      $stmt->close();
    } else {
      $errors[] = "ไม่สามารถเตรียมคำสั่ง SELECT ได้: " . $conn->error;
    }
  }
}
?>

<!DOCTYPE html>
<html lang="th">
<head>
  <meta charset="UTF-8">
  <title>สมัครสมาชิก</title>
  <style>
    body {
      font-family: sans-serif;
      background-color: #f4f4f4;
      height: 100vh;
      margin: 0;
      display: flex;
      align-items: center;
      justify-content: center;
    }
    .container {
      background: #fff;
      padding: 30px;
      border-radius: 10px;
      box-shadow: 0 0 10px rgba(0,0,0,0.1);
      width: 100%;
      max-width: 400px;
    }
    h2 { text-align: center; }
    .field-error {
      color: red;
      font-size: 14px;
      margin-top: -5px;
      margin-bottom: 8px;
    }
    .success {
      color: green;
      text-align: center;
      font-size: 18px;
      margin-top: 20px;
    }
    input, button {
      width: 100%;
      padding: 10px;
      margin: 8px 0;
      border-radius: 5px;
      border: 1px solid #ccc;
    }
    button {
      background-color: #007BFF;
      color: #fff;
      border: none;
      cursor: pointer;
      font-size: 16px;
    }
    button:hover { background-color: #0056b3; }
  </style>
</head>
<body>
  <div class="container">
    <h2>สมัครสมาชิก</h2>

    <?php if ($success): ?>
      <div class="success"><?= $success ?></div>
    <?php else: ?>
      <form method="POST" action="">
        <label>อีเมล:</label>
        <input type="email" name="email" value="<?= e($_POST['email'] ?? '') ?>" required>
        <?php if (isset($field_errors['email'])): ?>
          <div class="field-error"><?= e($field_errors['email']) ?></div>
        <?php endif; ?>

        <label>รหัสผ่าน:</label>
        <input type="password" name="password" required>
        <?php if (isset($field_errors['password'])): ?>
          <div class="field-error"><?= e($field_errors['password']) ?></div>
        <?php endif; ?>

        <label>ชื่อที่แสดง:</label>
        <input type="text" name="name" value="<?= e($_POST['name'] ?? '') ?>" required>
        <?php if (isset($field_errors['name'])): ?>
          <div class="field-error"><?= e($field_errors['name']) ?></div>
        <?php endif; ?>

        <input type="hidden" name="csrf_token" value="<?= e($_SESSION['csrf_token']) ?>">
        <button type="submit">สมัครสมาชิก</button>
      </form>
    <?php endif; ?>

    <?php if ($errors): ?>
      <div class="field-error" style="text-align:center;">
        <?php foreach ($errors as $e): ?>
          <?= e($e) ?><br>
        <?php endforeach; ?>
      </div>
    <?php endif; ?>
  </div>
</body>
</html>
