import sodium from "https://esm.run/libsodium-wrappers-sumo";

async function generateKeys(password, salt) {
        await sodium.ready;
    
        const mainHash = sodium.crypto_pwhash(
            32,
            password,
            salt,
            sodium.crypto_pwhash_OPSLIMIT_INTERACTIVE,
            sodium.crypto_pwhash_MEMLIMIT_INTERACTIVE,
            sodium.crypto_pwhash_ALG_ARGON2ID13
        );

        const encryptKey = sodium.crypto_kdf_derive_from_key(
            sodium.crypto_secretbox_KEYBYTES, 
            1,
            "encryptK",
            mainHash
        );

        const signKey = sodium.crypto_kdf_derive_from_key(
            sodium.crypto_auth_KEYBYTES, 
            2,
            "signKeyC",
            mainHash
        );

        return [encryptKey, sodium.to_base64(signKey, sodium.base64_variants.ORIGINAL), sodium.to_base64(salt,sodium.base64_variants.ORIGINAL)];
    }

window.generateKeys = generateKeys;