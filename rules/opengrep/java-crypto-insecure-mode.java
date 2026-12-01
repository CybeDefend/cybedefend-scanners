// Annotated test file for java-crypto-insecure-mode. Deliberately vulnerable: do not run.
package com.example.crypto;

import javax.crypto.Cipher;

public class Modes {
    public void examples() throws Exception {
        // ruleid: java-crypto-insecure-mode
        Cipher a = Cipher.getInstance("AES");
        // ruleid: java-crypto-insecure-mode
        Cipher b = Cipher.getInstance("AES/ECB/PKCS5Padding");
        // ruleid: java-crypto-insecure-mode
        Cipher c = Cipher.getInstance("aes/ecb/nopadding", "BC");
        // ruleid: java-crypto-insecure-mode
        Cipher d = Cipher.getInstance("RSA/ECB/NoPadding");
        // ruleid: java-crypto-insecure-mode
        Cipher e = Cipher.getInstance("RSA/NONE/NoPadding");

        // ok: java-crypto-insecure-mode
        Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
        // ok: java-crypto-insecure-mode
        Cipher cbc = Cipher.getInstance("AES/CBC/PKCS5Padding");
        // ok: java-crypto-insecure-mode
        Cipher oaep = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        // ok: java-crypto-insecure-mode
        Cipher wrap = Cipher.getInstance("AESWrap");
        // ok: java-crypto-insecure-mode
        Cipher des = Cipher.getInstance("DES/ECB/PKCS5Padding");
    }
}
