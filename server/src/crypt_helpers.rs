use openssl::{error::ErrorStack, pkey::Private, rsa::{Padding, Rsa}, symm::{Cipher, Crypter, Mode}};

pub fn asymm_decrypt( from: &[u8], to: &mut [u8], private_key: &Rsa<Private> ) -> Result<usize, ErrorStack> {
    private_key.private_decrypt(from, to, Padding::PKCS1_OAEP)
}

pub fn symm_encrypt( data: &[u8], key: &[u8;32], nonce: &[u8;12] ) -> Result<Vec<u8>, ErrorStack> {
    let cipher = Cipher::aes_256_gcm();

    let mut c = Crypter::new(cipher, Mode::Encrypt, key, Some(nonce))?;
    c.pad(false);

    let mut output = vec![0; data.len() + cipher.block_size()];
    let mut count = c.update(data, &mut output)?;
    count += c.finalize(&mut output[count..])?;
    output.truncate(count);

    let mut tag = [0u8; 16];
    c.get_tag(&mut tag)?;

    output.extend_from_slice(&tag);
    Ok(output)

}

pub fn symm_decrypt( data: &[u8], key: &[u8; 32], nonce: &[u8; 12] ) -> Result<Vec<u8>, openssl::error::ErrorStack> {
    if data.len() < 16 {
        return Err(openssl::error::ErrorStack::get());
    }

    let (ciphertext, tag) = data.split_at(data.len() - 16);

    let mut c = Crypter::new(
        Cipher::aes_256_gcm(),
        Mode::Decrypt,
        key,
        Some(nonce),
    )?;

    c.pad(false);

    let mut output = vec![0; ciphertext.len() + 16];

    let mut count = c.update(ciphertext, &mut output)?;

    c.set_tag(tag)?;

    count += c.finalize(&mut output[count..])?;

    output.truncate(count);

    Ok(output)
}