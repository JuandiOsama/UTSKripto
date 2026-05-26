<?php
// 1. Caesar Cipher
function caesarCipher($text, $key, $action) {
    $result = "";
    $key = (int)$key % 26;
    if ($action === 'decrypt') {
        $key = 26 - $key;
    }
    
    for ($i = 0; $i < strlen($text); $i++) {
        $char = $text[$i];
        if (ctype_alpha($char)) {
            $ascii = ord($char);
            $offset = ctype_upper($char) ? 65 : 97;
            $result .= chr((($ascii - $offset + $key) % 26) + $offset);
        } else {
            $result .= $char;
        }
    }
    return $result;
}

// 2. XOR Cipher
function xorCipher($text, $key, $action) {
    if (empty($key)) return "Key tidak boleh kosong!";
    if ($action === 'decrypt') {
        if (!ctype_xdigit($text)) return "Input harus berupa Hexadecimal untuk dekripsi!";
        $text = hex2bin($text);
    }

    $result = "";
    $keyLen = strlen($key);
    for ($i = 0; $i < strlen($text); $i++) {
        $result .= $text[$i] ^ $key[$i % $keyLen];
    }

    if ($action === 'encrypt') {
        return bin2hex($result);
    }
    return $result;
}

// 3. SHA-256 Hashing
function generateSHA256($text) {
    return hash('sha256', $text);
}

// 4. RSA Generator & Encryption
function generateRSAKeys() {
    $configPath = "C:/xampp/php/extras/ssl/openssl.cnf";
    $config = array(
        "digest_alg" => "sha256",
        "private_key_bits" => 2048,
        "private_key_type" => OPENSSL_KEYTYPE_RSA,
    );
    if (file_exists($configPath)) {
        $config["config"] = $configPath;
    }
    
    $res = openssl_pkey_new($config);
    if ($res === false) {
        return [
            'private' => "Gagal membuat Private Key. Pastikan konfigurasi OpenSSL aktif.", 
            'public' => "Gagal membuat Public Key."
        ];
    }
    openssl_pkey_export($res, $privateKey, null, $config);
    $publicKey = openssl_pkey_get_details($res)["key"];
    return ['private' => $privateKey, 'public' => $publicKey];
}

function rsaEncrypt($text, $publicKey) {
    if (openssl_public_encrypt($text, $encrypted, $publicKey)) {
        return base64_encode($encrypted);
    }
    return "Enkripsi Gagal. Pastikan Public Key valid.";
}

// 5. Digital Signature
function signDocument($text, $privateKey) {
    $configPath = "C:/xampp/php/extras/ssl/openssl.cnf";
    $config = array("digest_alg" => "sha256");
    if (file_exists($configPath)) {
        $config["config"] = $configPath;
    }
    if (openssl_sign($text, $signature, $privateKey, OPENSSL_ALGO_SHA256)) {
        return base64_encode($signature);
    }
    return "Signing Gagal. Pastikan Private Key valid.";
}

function verifyDocument($text, $signatureBase64, $publicKey) {
    $signature = base64_decode($signatureBase64);
    $step = openssl_verify($text, $signature, $publicKey, OPENSSL_ALGO_SHA256);
    if ($step === 1) {
        return "✅ VALID (Dokumen asli & belum dimodifikasi)";
    } elseif ($step === 0) {
        return "❌ INVALID (Dokumen atau Tanda Tangan telah diubah/tidak cocok)";
    } else {
        return "⚠️ Error saat verifikasi. Pastikan Public Key valid.";
    }
}

// --- ROUTING & PROCESS FORM ---
$menu = isset($_GET['menu']) ? $_GET['menu'] : 'caesar';
$output = '';
$rsaKeys = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = isset($_POST['action']) ? $_POST['action'] : '';
    
    switch ($menu) {
        case 'caesar':
            $text = isset($_POST['text']) ? $_POST['text'] : '';
            $key = isset($_POST['key']) ? $_POST['key'] : 0;
            $output = caesarCipher($text, $key, $action);
            break;
        case 'xor':
            $text = isset($_POST['text']) ? $_POST['text'] : '';
            $key = isset($_POST['key']) ? $_POST['key'] : '';
            $output = xorCipher($text, $key, $action);
            break;
        case 'sha256':
            $text = isset($_POST['text']) ? $_POST['text'] : '';
            $output = generateSHA256($text);
            break;
        case 'rsa':
            if (isset($_POST['generate_keys'])) {
                $rsaKeys = generateRSAKeys();
            } else {
                $text = isset($_POST['text']) ? $_POST['text'] : '';
                $pubKey = isset($_POST['pub_key']) ? $_POST['pub_key'] : '';
                $output = rsaEncrypt($text, $pubKey);
            }
            break;
        case 'signature':
            $text = isset($_POST['text']) ? $_POST['text'] : '';
            if ($action === 'sign') {
                $privKey = isset($_POST['priv_key']) ? $_POST['priv_key'] : '';
                $output = signDocument($text, $privKey);
            } else {
                $sig = isset($_POST['signature']) ? $_POST['signature'] : '';
                $pubKey = isset($_POST['pub_key']) ? $_POST['pub_key'] : '';
                $output = verifyDocument($text, $sig, $pubKey);
            }
            break;
    }
}
?>

<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CryptoTool - Premium Cryptography Super App</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
    <style>
        body { font-family: 'Plus Jakarta Sans', sans-serif; }
        .mono { font-family: 'JetBrains Mono', monospace; }
    </style>
</head>
<body class="bg-slate-950 text-slate-100 min-h-screen flex flex-col antialiased">

    <header class="bg-slate-900/80 backdrop-blur-md border-b border-slate-800 sticky top-0 z-50 px-6 py-4">
        <div class="max-w-6xl mx-auto flex flex-col sm:flex-row justify-between items-center gap-4">
            <div class="flex items-center gap-3">
                <div class="bg-indigo-600 p-2 rounded-xl text-white shadow-lg shadow-indigo-500/30">
                    <svg xmlns="http://www.w3.org/2000/svg" class="h-6 w-6" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" /></svg>
                </div>
                <div>
                    <h1 class="text-xl font-bold tracking-tight text-white">OsamaCOM</h1>
                    <p class="text-xs text-slate-400 font-medium">Outcome-Based PjBL Platform</p>
                </div>
            </div>
        </div>
    </header>

    <main class="flex-grow max-w-6xl w-full mx-auto p-4 md:p-8 grid grid-cols-1 lg:grid-cols-12 gap-8">
        
        <nav class="lg:col-span-4 flex flex-col gap-2">
            <p class="text-xs font-bold text-slate-500 uppercase tracking-wider px-3 mb-1">Daftar Modul Kriptografi</p>
            
            <a href="?menu=caesar" class="flex items-center gap-3 px-4 py-3.5 rounded-xl border transition-all duration-200 <?php echo $menu === 'caesar' ? 'bg-indigo-600/10 border-indigo-500 text-indigo-400 shadow-lg shadow-indigo-500/5' : 'bg-slate-900 border-slate-800 hover:bg-slate-800/60 text-slate-400 hover:text-slate-200' ?>">
                <svg xmlns="http://www.w3.org/2000/svg" class="h-5 w-5" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 4v16m8-8H4" /></svg>
                <div class="text-left"><span class="text-xs block text-slate-500 font-mono">Modul 01</span><span class="font-semibold text-sm">Caesar Cipher</span></div>
            </a>

            <a href="?menu=xor" class="flex items-center gap-3 px-4 py-3.5 rounded-xl border transition-all duration-200 <?php echo $menu === 'xor' ? 'bg-indigo-600/10 border-indigo-500 text-indigo-400 shadow-lg shadow-indigo-500/5' : 'bg-slate-900 border-slate-800 hover:bg-slate-800/60 text-slate-400 hover:text-slate-200' ?>">
                <svg xmlns="http://www.w3.org/2000/svg" class="h-5 w-5" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 7h6m0 10v-3m-3 3h.01M9 17h.01M9 14h.01M12 14h.01M15 11h.01M12 11h.01M9 11h.01M7 21h10a2 2 0 002-2V5a2 2 0 00-2-2H7a2 2 0 00-2 2v14a2 2 0 002 2z" /></svg>
                <div class="text-left"><span class="text-xs block text-slate-500 font-mono">Modul 02</span><span class="font-semibold text-sm">XOR Cipher</span></div>
            </a>

            <a href="?menu=sha256" class="flex items-center gap-3 px-4 py-3.5 rounded-xl border transition-all duration-200 <?php echo $menu === 'sha256' ? 'bg-indigo-600/10 border-indigo-500 text-indigo-400 shadow-lg shadow-indigo-500/5' : 'bg-slate-900 border-slate-800 hover:bg-slate-800/60 text-slate-400 hover:text-slate-200' ?>">
                <svg xmlns="http://www.w3.org/2000/svg" class="h-5 w-5" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" /></svg>
                <div class="text-left"><span class="text-xs block text-slate-500 font-mono">Modul 03</span><span class="font-semibold text-sm">SHA-256 Hasher</span></div>
            </a>

            <a href="?menu=rsa" class="flex items-center gap-3 px-4 py-3.5 rounded-xl border transition-all duration-200 <?php echo $menu === 'rsa' ? 'bg-indigo-600/10 border-indigo-500 text-indigo-400 shadow-lg shadow-indigo-500/5' : 'bg-slate-900 border-slate-800 hover:bg-slate-800/60 text-slate-400 hover:text-slate-200' ?>">
                <svg xmlns="http://www.w3.org/2000/svg" class="h-5 w-5" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 7a2 2 0 012 2m4 0a6 6 0 01-7.743 5.743L11 17H9v2H7v2H4a1 1 0 01-1-1v-2.586a1 1 0 01.293-.707l5.964-5.964A6 6 0 1121 9z" /></svg>
                <div class="text-left"><span class="text-xs block text-slate-500 font-mono">Modul 04</span><span class="font-semibold text-sm">RSA Key & Encrypt</span></div>
            </a>

            <a href="?menu=signature" class="flex items-center gap-3 px-4 py-3.5 rounded-xl border transition-all duration-200 <?php echo $menu === 'signature' ? 'bg-indigo-600/10 border-indigo-500 text-indigo-400 shadow-lg shadow-indigo-500/5' : 'bg-slate-900 border-slate-800 hover:bg-slate-800/60 text-slate-400 hover:text-slate-200' ?>">
                <svg xmlns="http://www.w3.org/2000/svg" class="h-5 w-5" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15.232 5.232l3.536 3.536m-2.036-5.036a2.5 2.5 0 113.536 3.536L6.5 21.036H3v-3.572L16.732 3.732z" /></svg>
                <div class="text-left"><span class="text-xs block text-slate-500 font-mono">Modul 05</span><span class="font-semibold text-sm">Digital Signature</span></div>
            </a>
        </nav>

        <section class="lg:col-span-8 flex flex-col gap-6">
            <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-xl">
                
                <?php if ($menu === 'caesar'): ?>
                    <h2 class="text-lg font-bold text-white mb-1 flex items-center gap-2">Caesar Cipher Tool</h2>
                    <p class="text-xs text-slate-400 mb-5">Algoritma substitusi klasik berbasis pergeseran posisi karakter indeks alfabet.</p>
                    
                    <form method="POST" class="space-y-4">
                        <div>
                            <label class="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-2">Input Teks (Plaintext / Ciphertext)</label>
                            <textarea name="text" rows="3" required class="w-full bg-slate-950 border border-slate-800 rounded-xl p-3 text-sm focus:outline-none focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500 font-medium transition" placeholder="Masukkan pesan disini..."><?php echo isset($_POST['text']) && $action !== 'decrypt' ? htmlspecialchars($_POST['text']) : ''; ?></textarea>
                        </div>
                        <div>
                            <label class="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-2">Kunci / Shift Value (Angka)</label>
                            <input type="number" name="key" min="1" max="25" required class="w-full bg-slate-950 border border-slate-800 rounded-xl p-3 text-sm focus:outline-none focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500 transition" value="<?php echo isset($_POST['key']) ? htmlspecialchars($_POST['key']) : '3'; ?>">
                        </div>
                        <div class="flex gap-4 pt-2">
                            <button type="submit" name="action" value="encrypt" class="flex-1 bg-indigo-600 hover:bg-indigo-500 text-white font-semibold py-3 rounded-xl shadow-lg shadow-indigo-600/20 transition-all">Enkripsi Data</button>
                            <button type="submit" name="action" value="decrypt" class="flex-1 bg-slate-800 hover:bg-slate-700 text-slate-200 font-semibold py-3 rounded-xl border border-slate-700 transition-all">Dekripsi Data</button>
                        </div>
                    </form>

                <?php elseif ($menu === 'xor'): ?>
                    <h2 class="text-lg font-bold text-white mb-1">XOR Cipher (Binary-to-Hex)</h2>
                    <p class="text-xs text-slate-400 mb-5">Operasi logika XOR simetris. Output berupa string Hexadecimal agar aman dari karakter khusus.</p>
                    
                    <form method="POST" class="space-y-4">
                        <div>
                            <label class="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-2">Data Input</label>
                            <textarea name="text" rows="3" required class="w-full bg-slate-950 border border-slate-800 rounded-xl p-3 text-sm focus:outline-none focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500 transition" placeholder="Pesan biasa (untuk enkripsi) ATAU string Hex (untuk dekripsi)..."></textarea>
                        </div>
                        <div>
                            <label class="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-2">Secret Key (String)</label>
                            <input type="text" name="key" required class="w-full bg-slate-950 border border-slate-800 rounded-xl p-3 text-sm focus:outline-none focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500 transition" placeholder="Masukkan kata kunci...">
                        </div>
                        <div class="flex gap-4 pt-2">
                            <button type="submit" name="action" value="encrypt" class="flex-1 bg-indigo-600 hover:bg-indigo-500 text-white font-semibold py-3 rounded-xl shadow-lg shadow-indigo-600/20 transition-all">XOR Enkripsi</button>
                            <button type="submit" name="action" value="decrypt" class="flex-1 bg-slate-800 hover:bg-slate-700 text-slate-200 font-semibold py-3 rounded-xl border border-slate-700 transition-all">XOR Dekripsi</button>
                        </div>
                    </form>

                <?php elseif ($menu === 'sha256'): ?>
                    <h2 class="text-lg font-bold text-white mb-1">SHA-256 Hash Generator</h2>
                    <p class="text-xs text-slate-400 mb-5">Fungsi hash satu arah (One-way Cryptographic Hash) berukuran fixed 256-bit untuk integritas data.</p>
                    
                    <form method="POST" class="space-y-4">
                        <div>
                            <label class="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-2">Plain String Data</label>
                            <textarea name="text" rows="4" required class="w-full bg-slate-950 border border-slate-800 rounded-xl p-3 text-sm focus:outline-none focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500 transition" placeholder="Ketik kalimat atau paragraf yang akan ditransformasi menjadi nilai hash..."></textarea>
                        </div>
                        <button type="submit" class="w-full bg-indigo-600 hover:bg-indigo-500 text-white font-semibold py-3 rounded-xl shadow-lg shadow-indigo-600/20 transition-all">Generate SHA-256 Hash</button>
                    </form>

                <?php elseif ($menu === 'rsa'): ?>
                    <h2 class="text-lg font-bold text-white mb-1">RSA Asymmetric Tool</h2>
                    <p class="text-xs text-slate-400 mb-5">Kriptografi kunci asimetris. Dilengkapi modul generator pasangan kunci otomatis via OpenSSL.</p>
                    
                    <form method="POST" class="mb-6 p-4 bg-slate-950 rounded-xl border border-slate-800">
                        <div class="flex justify-between items-center mb-3">
                            <span class="text-xs font-bold text-slate-400 uppercase tracking-wider block">Tahap 1: Inisialisasi Keypair</span>
                            <button type="submit" name="generate_keys" class="text-xs bg-indigo-600 hover:bg-indigo-500 text-white font-semibold px-3 py-1.5 rounded-lg transition">Generate 2048-bit RSA Keys</button>
                        </div>
                        
                        <?php if ($rsaKeys): ?>
                            <div class="space-y-3 mt-3">
                                <div>
                                    <label class="block text-[10px] uppercase font-bold text-indigo-400 mb-1 font-mono">Public Key (Enkripsi / Verifikasi):</label>
                                    <textarea readonly class="w-full bg-slate-900 text-[11px] text-slate-300 rounded-lg p-2 font-mono h-20 border border-slate-800 select-all"><?php echo $rsaKeys['public']; ?></textarea>
                                </div>
                                <div>
                                    <label class="block text-[10px] uppercase font-bold text-amber-500 mb-1 font-mono">Private Key (Dekripsi / Signing):</label>
                                    <textarea readonly class="w-full bg-slate-900 text-[11px] text-slate-300 rounded-lg p-2 font-mono h-20 border border-slate-800 select-all"><?php echo $rsaKeys['private']; ?></textarea>
                                </div>
                            </div>
                        <?php endif; ?>
                    </form>

                    <form method="POST" class="space-y-4">
                        <span class="text-xs font-bold text-slate-400 uppercase tracking-wider block border-t border-slate-800 pt-4">Tahap 2: Operasi Enkripsi RSA</span>
                        <div>
                            <label class="block text-xs text-slate-400 mb-2">Pesan Rahasia</label>
                            <input type="text" name="text" required class="w-full bg-slate-950 border border-slate-800 rounded-xl p-3 text-sm focus:outline-none focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500 transition" placeholder="Ketik pesan singkat...">
                        </div>
                        <div>
                            <label class="block text-xs text-slate-400 mb-2">Public Key Penerima</label>
                            <textarea name="pub_key" rows="3" required placeholder="Tempel sertifikat -----BEGIN PUBLIC KEY----- disini..." class="w-full bg-slate-950 border border-slate-800 rounded-xl p-3 font-mono text-xs focus:outline-none focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500 transition"></textarea>
                        </div>
                        <button type="submit" class="w-full bg-indigo-600 hover:bg-indigo-500 text-white font-semibold py-3 rounded-xl shadow-lg shadow-indigo-600/20 transition-all">Enkripsi dengan Kunci Publik</button>
                    </form>

                <?php elseif ($menu === 'signature'): ?>
                    <h2 class="text-lg font-bold text-white mb-1">Digital Signature (Sign & Verify)</h2>
                    <p class="text-xs text-slate-400 mb-5">Menjamin aspek *Authenticity* dan *Non-repudiation* berkas menggunakan metode tanda tangan digital SHA256withRSA.</p>
                    
                    <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
                        <form method="POST" class="space-y-3 p-4 bg-slate-950 rounded-xl border border-slate-800 flex flex-col justify-between">
                            <input type="hidden" name="action" value="sign">
                            <div>
                                <h3 class="text-xs font-bold text-amber-500 uppercase tracking-wider mb-3">1. Sign Generator</h3>
                                <div class="space-y-3">
                                    <div>
                                        <label class="block text-[11px] text-slate-500 mb-1">Dokumen Asli / Teks</label>
                                        <textarea name="text" rows="2" required class="w-full text-xs bg-slate-900 border border-slate-800 rounded-lg p-2 focus:outline-none focus:border-indigo-500 transition"></textarea>
                                    </div>
                                    <div>
                                        <label class="block text-[11px] text-slate-500 mb-1">Private Key</label>
                                        <textarea name="priv_key" rows="3" required placeholder="-----BEGIN PRIVATE KEY-----" class="w-full text-[10px] bg-slate-900 border border-slate-800 rounded-lg p-2 font-mono focus:outline-none focus:border-indigo-500 transition"></textarea>
                                    </div>
                                </div>
                            </div>
                            <button type="submit" class="w-full text-xs bg-amber-600 hover:bg-amber-500 text-white font-semibold py-2.5 rounded-lg transition mt-3">Buat Tanda Tangan</button>
                        </form>

                        <form method="POST" class="space-y-3 p-4 bg-slate-950 rounded-xl border border-slate-800">
                            <input type="hidden" name="action" value="verify">
                            <h3 class="text-xs font-bold text-emerald-500 uppercase tracking-wider mb-3">2. Validator Signature</h3>
                            <div class="space-y-3">
                                <div>
                                    <label class="block text-[11px] text-slate-500 mb-1">Isi Dokumen Terkini</label>
                                    <textarea name="text" rows="1" required class="w-full text-xs bg-slate-900 border border-slate-800 rounded-lg p-2 focus:outline-none focus:border-indigo-500 transition"></textarea>
                                </div>
                                <div>
                                    <label class="block text-[11px] text-slate-500 mb-1">Digital Signature (Base64)</label>
                                    <textarea name="signature" rows="2" required class="w-full text-[10px] bg-slate-900 border border-slate-800 rounded-lg p-2 font-mono focus:outline-none focus:border-indigo-500 transition"></textarea>
                                </div>
                                <div>
                                    <label class="block text-[11px] text-slate-500 mb-1">Public Key Penandatangan</label>
                                    <textarea name="pub_key" rows="2" required placeholder="-----BEGIN PUBLIC KEY-----" class="w-full text-[10px] bg-slate-900 border border-slate-800 rounded-lg p-2 font-mono focus:outline-none focus:border-indigo-500 transition"></textarea>
                                </div>
                            </div>
                            <button type="submit" class="w-full text-xs bg-emerald-600 hover:bg-emerald-500 text-white font-semibold py-2.5 rounded-lg transition mt-2">Verifikasi Dokumen</button>
                        </form>
                    </div>
                <?php endif; ?>

            </div>

            <?php if (!empty($output)): ?>
                <div class="bg-slate-900 border border-slate-800 rounded-2xl p-6 shadow-xl relative overflow-hidden">
                    <div class="absolute top-0 left-0 right-0 h-[2px] bg-gradient-to-r from-emerald-500 to-teal-500"></div>
                    <div class="flex justify-between items-center mb-3">
                        <h3 class="text-xs font-bold text-slate-400 uppercase tracking-wider flex items-center gap-2">
                            <span class="w-2 h-2 rounded-full bg-emerald-500 animate-pulse"></span> Terminal Output
                        </h3>
                        <button onclick="copyToClipboard()" class="text-[11px] bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 font-medium px-2.5 py-1 rounded-md transition-all active:scale-95">Salin Teks</button>
                    </div>
                    <div class="bg-slate-950 border border-slate-850 rounded-xl p-4 shadow-inner">
                        <p id="outputText" class="mono text-sm break-all text-emerald-400 tracking-wide leading-relaxed font-medium"><?php echo nl2br(htmlspecialchars($output)); ?></p>
                    </div>
                </div>
            <?php endif; ?>

        </section>
    </main>

    <footer class="bg-slate-900/40 border-t border-slate-900 py-6 text-center text-xs text-slate-500 font-medium">
        &copy; <?php echo date("Y"); ?> CryptoTool Premium Super App. All Rights Reserved.
    </footer>

    <script>
        function copyToClipboard() {
            const textElement = document.getElementById("outputText");
            if (!textElement) return;
            
            // Bersihkan tag <br> jika ada
            const textToCopy = textElement.innerText || textElement.textContent;
            
            navigator.clipboard.writeText(textToCopy).then(() => {
                alert("Berhasil menyalin data hasil enkripsi/proses!");
            }).catch(err => {
                console.error("Gagal menyalin text: ", err);
            });
        }
    </script>

</body>
</html>