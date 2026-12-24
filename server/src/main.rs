use std::{fs::{self}, net::UdpSocket};

use openssl::{pkey::{Private, Public}, rsa::Rsa};

mod comm;
mod handle;
mod crypt_helpers;
mod database;
use crate::{comm::recv_conn, database::Database};

fn load_keys() -> (Rsa<Private>, Rsa<Public>) {

    let priv_pem = fs::read("private.pem");
    let pub_pem  = fs::read("public.pem");
    
    if let Ok(priv_pem) = priv_pem && let Ok(pub_pem) = pub_pem {
        let private = Rsa::private_key_from_pem(&priv_pem).expect("unable to decode private key read from file.");
        let public  = Rsa::public_key_from_pem(&pub_pem).expect("unable to decode public key read from file.");
        return (private, public);
    }else{
        let rsa = Rsa::generate(2048).expect("generateing 2048 bit rsa");
        let priv_pem = rsa.private_key_to_pem().expect("create private key pem");
        let pub_pem  = rsa.public_key_to_pem().expect("create public key pem");
        fs::write("private.pem", &priv_pem).expect("write private key to file");
        fs::write("public.pem",  &pub_pem).expect("write public key to file");
        let private = Rsa::private_key_from_pem(&priv_pem).expect("decoding private key from generated pem");
        let public  = Rsa::public_key_from_pem(&pub_pem).expect("decoding public key from generated pem");
        return (private, public);
    }

}

fn main() {
    let socket = UdpSocket::bind("0.0.0.0:8000").expect("unable to bind to 0.0.0.0:8000");

    let (private_key, _public_key) = load_keys();

    let mut database = Database::new();

    loop {
        recv_conn(&socket, &private_key, &mut database);
    }
}
