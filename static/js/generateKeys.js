import { argon2id } from "https://esm.run/hash-wasm";

async function generateKeys(password, salt) {
        function byteToBase64(buf) {
            const binaryString = String.fromCharCode(...new Uint8Array(buf));
            return btoa(binaryString);
        }
    
        const mainHash = await argon2id({
            password: password,
            salt: salt, 
            parallelism: 1,
            iterations: 256,
            memorySize: 512,
            hashLength: 32,
            outputType: 'binary'
        });

        const mainHashImport = await self.crypto.subtle.importKey( 
            "raw",
            mainHash,
            "HKDF",
            false,
            ["deriveKey"]
        );

        const encoder = new TextEncoder();

        const encryptKey = await self.crypto.subtle.deriveKey(
            {
                name: "HKDF",
                hash: "SHA-256",
                salt: new Uint8Array(), 
                info: encoder.encode("encryptKey-context") 
            },
            mainHashImport,
            { name: "AES-GCM", length: 256 },
            true,
            ["encrypt", "decrypt"]
        );

        const signKey = await self.crypto.subtle.deriveKey(
            {
                name: "HKDF",
                hash: "SHA-256",
                salt: new Uint8Array(),
                info: encoder.encode("signKey-context") 
            },
            mainHashImport,
            { name: "HMAC", hash: "SHA-256" , length: 256},
            true,
            ["sign", "verify"]
        );

        const encryptKeyRaw = await self.crypto.subtle.exportKey("raw", encryptKey);
        const signKeyRaw = await self.crypto.subtle.exportKey("raw", signKey);
    
        return [byteToBase64(encryptKeyRaw), byteToBase64(signKeyRaw), byteToBase64(salt)];
    }

window.generateKeys = generateKeys;