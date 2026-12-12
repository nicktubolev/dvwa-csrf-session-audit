<?php

// РГР v16, V-04 (CWE-330/341, CWE-1004): ідентифікатор із CSPRNG (160 біт),
// cookie з HttpOnly, SameSite та Secure (якщо з'єднання HTTPS).
$html = "";

if ($_SERVER['REQUEST_METHOD'] == "POST") {
	$cookie_value = bin2hex(random_bytes(20));
	setcookie("dvwaSession", $cookie_value, [
		'expires'  => time() + 3600,
		'path'     => '/vulnerabilities/weak_id/',
		'secure'   => !empty($_SERVER['HTTPS']),
		'httponly' => true,
		'samesite' => 'Strict',
	]);
}
?>
