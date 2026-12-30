use std::io::{Read, Write};

use age::secrecy::SecretString;
use anyhow::{Context, Result};

const ENCRYPT_WORK_FACTOR: u8 = 10;
const MAX_DECRYPT_WORK_FACTOR: u8 = 14;

pub fn encrypt_backup(plaintext: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    let mut recipient = age::scrypt::Recipient::new(SecretString::from(passphrase.to_owned()));
    recipient.set_work_factor(ENCRYPT_WORK_FACTOR);
    let encryptor = age::Encryptor::with_recipients(std::iter::once(
        &recipient as &dyn age::Recipient,
    ))
    .context("age recipient was rejected")?;
    let mut encrypted = Vec::new();
    let mut writer = encryptor
        .wrap_output(&mut encrypted)
        .context("age output could not be created")?;
    writer
        .write_all(plaintext)
        .context("age plaintext could not be written")?;
    writer.finish().context("age output could not be finished")?;
    Ok(encrypted)
}

pub fn decrypt_backup(encrypted: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    let mut identity = age::scrypt::Identity::new(SecretString::from(passphrase.to_owned()));
    identity.set_max_work_factor(MAX_DECRYPT_WORK_FACTOR);
    let decryptor = age::Decryptor::new(encrypted).context("invalid age file")?;
    let mut reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .context("age decryption failed")?;
    let mut plaintext = Vec::new();
    reader
        .read_to_end(&mut plaintext)
        .context("age plaintext could not be read")?;
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
    use sha2::{Digest, Sha256};

    const SPEC_PIECE: &str = concat!(
        "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IHNjcnlwdCBCMUtORHNONEFya082MlpxV3k1WVJ3IDEw",
        "Ck5SSzF0UEdlQklNd3lXQUQrRXh5V1ZRZDhkTzlXSFU4bnBPcEVZQUJPNUUKLS0tIEs5Q2NOYlht",
        "QmtlTVhpZ3pic3hoWTMwN2hjcy9nNjMzSHh1U2xzaVVKY0EK2IPxJMUTJczotMZVseyVG8ZbM252",
        "xOThGE/2s/iA1WWhO4U0EKJouF7DfnUT/7hlGNOkCiPrl19mXqArQgJxFXS4lNQUm7/mO/nc2s3h",
        "CoQsqudNES80uQi7Fi42V0u4if4bOisz1ticIeM6PgXuIp2zgw4M/K07wlzxnykX9SRnoYuHiTuA",
        "XZCPn2/B6f6MMffEntYybBZGFHmye4U4t5bRzfGuPkYtJcMnO3NTM4bMgJZH4gllXWYnkU9kWzGL",
        "RXxObBTvcgJmTFtS9A0jE1RcbbBepCyzi8ccLd7yPV19woSwF6VvoQvXyT3S2M4K7WjhLijWduf4",
        "gWZdwj6FDiNYHaW+HolXkd5AYPjnW4g5I8BStmvmqr8INpZh60yiHr1vEgLFLhxazmjAMjFd+amL",
        "GmAo3TjHeaf+eU3lTO8U55HKNzmqFcHd5Wwa0qtAuUjNhBzIJXvSwnA1lq53xgIMQ210ORvXJe+0",
        "ybqRmOpJr8/aryR7j1GG5PGsZVdSl33dhVqlIhneJ6RYNwuNcyCOgn0XKn//uQq95gnzdqXglnlI",
        "3A/GZQB71f1CRK9KAYiWvGwP6Sp6B9EPDUVHRLgkS4yP4BVZePh4H75fQZ4Ja4W4NB8MjrbYnxGf",
        "fwgkzy/Zet87zH/ITTvWs581Ohp1cL78zxZwdPKx+LufRsV/yDIG5rgmLSfVU+DuomaOsUx2PtrY",
        "1Pu4xnU3jK74ScxZp/ABsK4n9bw6GwgNTwoJFn01ax1D0QD4g2vW4HTTvZEEoioGuFtcdc9BIsmV",
        "XJqrKLtmnQL1OPkh1qTAB/T0GEfv04ucftI+++V0VM4FKERcywV8GsDHgzuwkRVDt5rhZFLykoCV",
        "sv+WV53ujwCGdYa5FqDtDcHrINZVJadXYOUwbQNZlAo2zHvx+HVywtcBlhcRefxzbBL0UK69Dyql",
        "UnZMsoqxvE9zyte4hG3XZ5xclL3KhU3cgl/yxlnLjBPzz9qrRE88HCrpsM8CJINRh5xPrlEY/Zrr",
        "iutgMHpl2s/rmFqUtdNWpNvKyM1zXyq2xs/rZ2viNc9sGd71GpZiMswN8jL6u+c/roGQgCJHncAa",
        "qXzzuIEELIUW5Lz9tOn1QaMxdqicjMYg3nAnYUbYgx9Bw17cjQiki3QOkCPOnyZWNoy7d7wrgjFp",
        "Fgw4PXU5njfGy4u4W/NC9mFkGnuZD17lS/ldS0EnKsd/JRdm631qW+5GUy28ZpC7AjFDQFDtEmXU",
        "7xNJWQAMs0qxlYz491avcStKbCd/XWeEX9WUS82t2tGcZbu2RKnJtdfFMRLdFEMPkSito4hhVhrC",
        "y7Uen3j/cEfyAV356ZEPuv3ny+R0mI0bbgCGM8Qr7ITDeeOes/KQm0HxnXN6OcDc/hxbASme+wOW",
        "UQMPCBLZMdQU"
    );

    #[test]
    fn passphrase_round_trip_uses_work_factor_ten() {
        let plaintext = b"backup piece";
        let encrypted = encrypt_backup(plaintext, "M4XW6ZDJNZTSA3LBNFWCA5DPOBUWG4ZA").unwrap();
        let header = String::from_utf8_lossy(&encrypted[..encrypted.len().min(160)]);
        assert!(header.starts_with("age-encryption.org/v1\n-> scrypt "));
        assert!(header.contains(" 10\n"));
        assert_eq!(
            decrypt_backup(&encrypted, "M4XW6ZDJNZTSA3LBNFWCA5DPOBUWG4ZA").unwrap(),
            plaintext
        );
        assert!(decrypt_backup(&encrypted, "GR2WY3DFOI3HK4TFNZSWK4TBNRWGS3TF").is_err());
    }

    #[test]
    fn decrypts_the_specification_piece() {
        let encrypted = BASE64.decode(SPEC_PIECE).unwrap();
        let plaintext = decrypt_backup(&encrypted, "M4XW6ZDJNZTSA3LBNFWCA5DPOBUWG4ZA").unwrap();
        assert_eq!(plaintext.len(), 1024);
        assert_eq!(
            hex::encode(Sha256::digest(&plaintext)),
            "50688be457052975302b1f344d87b0916dc90f4d83ee48e9dbe4dfd184fc5455"
        );
        let text = String::from_utf8(plaintext).unwrap();
        assert!(text.starts_with("<content xmlns='urn:xmpp:backup:0' account='alice@a.example'"));
        assert!(text.trim_end().ends_with("</content>"));
    }
}
