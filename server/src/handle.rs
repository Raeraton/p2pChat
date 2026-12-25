use std::{net::{SocketAddr, UdpSocket}, cmp::min};

use openssl::{pkey::Private, rand::rand_bytes, rsa::Rsa};

use crate::{crypt_helpers::{asymm_decrypt, symm_decrypt, symm_encrypt}, database::Database};

pub fn handle_client_package( sock: &UdpSocket, addr: SocketAddr, msg: &[u8], private_key: &Rsa<Private>, database: &mut Database) {

    if msg.len() < 1 {
        return;
    }

    if msg[0] == 0 { // handshake
        handshake(sock, addr, &msg[1..], private_key, database);
    }
    else if msg[0] == 1 {
        handle_client_request(sock, addr, &msg[1..], database);
    }
    else {
        eprintln!("invalid package from {} -> {}", addr.to_string(), hex::encode(msg));
    }

}

fn handshake(sock: &UdpSocket, addr: SocketAddr, msg: &[u8], private_key: &Rsa<Private>, database: &mut Database) {
    let mut decrypted_message_buff = [0;2048];
    let len = asymm_decrypt(msg, &mut decrypted_message_buff, private_key);

    if let Err(err) = len {
        eprintln!("handshake decryption error {} from {}", err.to_string(), addr.to_string() );
        return;
    }

    let msg = &decrypted_message_buff[..len.unwrap()];

    if msg.len() < 1 {
        eprintln!("handshake message too short from {}", addr.to_string());
        return;
    }

    if msg[0] == 0 {
        register(sock, addr, &msg[1..], database);
    }
    else if msg[0] == 1 {
        login(sock, addr, &msg[1..], database);
    }else{
        eprintln!("invalid handshake from {}", addr.to_string());
    }

}

/// msg:
/// 0..32 uname
/// 32..64 passkey - doesnt realy matters can be hash, text, whatever
/// 64..96 encryption key sync
/// resp:
/// 0..12 nonce
/// 12.. data
/// data:
/// 0.. OK | <error>
fn register(sock: &UdpSocket, addr: SocketAddr, msg: &[u8], database: &mut Database){
    
    if msg.len() < 96 {
        eprintln!("register package too small from {}", addr.to_string());
        return;
    }

    let name = &msg[0..32];

    let mut passkey= [0;32];
    passkey.copy_from_slice(&msg[32..64]);
    
    let encryption_key: &[u8;32] = &msg[64..96].try_into().unwrap();

    if let Err(e) = database.register_user(name, passkey) {
        handle_error(sock, addr, e.to_string(), encryption_key);
        return;
    }

    send_reply(sock, addr, "OK".as_bytes(), encryption_key);

}

/// msg:
/// 0..32 uname
/// 32..64 passkey - doesnt realy matters can be hash, text, whatever
/// 64..96 encryption key sync
/// resp:
/// 0..12 nonce
/// 12..44 session key || 12.. error
fn login(sock: &UdpSocket, addr: SocketAddr, msg: &[u8], database: &mut Database){
    
    if msg.len() < 96 {
        eprintln!("login package too small from {}", addr.to_string());
        return;
    }

    let name = &msg[0..32];

    let mut passkey = [0;32];
    passkey.copy_from_slice(&msg[32..64]);
    
    let encryption_key: &[u8;32] = &msg[64..96].try_into().unwrap();
    
    if let Err(e) = database.login(name, passkey, addr, *encryption_key ) {
        handle_error(sock, addr, e.to_string(), encryption_key);
    }

    send_reply(sock, addr, "OK".as_bytes(), encryption_key);

    return

}

/// msg:
/// 0..12 nonce
/// 12.. data
fn handle_client_request(sock: &UdpSocket, addr: SocketAddr, msg: &[u8], database: &mut Database) {

    let user = match database.get_user_by_addr(&addr){
        Ok(val) => val,
        Err(e) => {
            eprintln!("error request get user by addr {} from {}", e.to_string(), addr.to_string());
            return;
        }
    };

    let connection = user.connection.as_ref().expect("handle client - connection must be some");

    let nonce: [u8;12] = match msg[..12].try_into() {
        Ok(val) => val,
        Err(e) => {
            eprintln!("error request try into nonce {} from {}", e.to_string(), addr.to_string());
            return;
        }
    };

    let request_body = match symm_decrypt(&msg[12..], &connection.encryption_key, &nonce) {
        Ok(val) => val,
        Err(e) => {
            handle_error(sock, addr, e.to_string(), &connection.encryption_key);
            return;
        }
    };

    if request_body.len() < 1 {
        handle_error(sock, addr, String::from("requst body too short"), &connection.encryption_key);
        return;
    }

    match request_body[0] {
        0 => { // ping
            handle_ping(sock, addr, &connection.encryption_key.clone(), database);
        }
        1 => { // finish
            handle_finish(sock, addr, &connection.encryption_key.clone(), database);
        }
        2 => { // list online users
            handle_list_online(sock, addr, &request_body[1..], &connection.encryption_key.clone(), database);
        }
        _ => {
            handle_error(sock, addr, String::from("wrong request type"), &connection.encryption_key);
            return;
        }
    }



}

fn handle_ping(sock: &UdpSocket, addr: SocketAddr, encryption_key: &[u8;32], database: &mut Database){
    match database.ping_user_by_addr(&addr){
        Ok(()) => send_reply(sock, addr, "OK".as_bytes(), encryption_key),
        Err(e) => handle_error(sock, addr, e.to_string(), encryption_key)
    }
}

fn handle_finish(sock: &UdpSocket, addr: SocketAddr, encryption_key: &[u8;32], database: &mut Database){
    match database.close_connection_by_addr(&addr){
        Ok(()) => send_reply(sock, addr, "OK".as_bytes(), encryption_key),
        Err(e) => handle_error(sock, addr, e.to_string(), encryption_key)
    }
}

/// msg
/// 0..1 count - mtu max size, wordsize 8 byte
/// resp  ~ * usercount / count + 1
/// 
fn handle_list_online(sock: &UdpSocket, addr: SocketAddr, msg: &[u8], encryption_key: &[u8;32], database: &mut Database){

    if msg.len() < 1{
        handle_error(sock, addr, String::from("package too short"), encryption_key);
        return;
    }

    let usernames = database.get_online_users_names();

    let mtu_safe_size= 8 * usize::from(msg[0]);
    let count_per_package = mtu_safe_size / 32;

    if count_per_package == 0 {
        handle_error(sock, addr, String::from("mtu is too small ") + &mtu_safe_size.to_string(), encryption_key);
        return;
    }

    let iterations = {
        let mut n = usernames.len() / count_per_package;
        if usernames.len() % count_per_package != 0 {
            n += 1;
        }
        n
    };

    for i in 0..iterations{
        let mut to_send = Vec::with_capacity(count_per_package * 32);

        let from = i * count_per_package;
        let to = min( (i+1)*count_per_package, usernames.len() );

        for uname in &usernames[from..to]{
            to_send.extend_from_slice(uname);
        }

        send_reply(sock, addr, &to_send, encryption_key);
    }
    
}




fn handle_error(sock: &UdpSocket, addr: SocketAddr, error: String, encryption_key: &[u8;32]){
    eprintln!("[ERROR] {}", error);

    let mut nonce = [0;12];
    if let Err(e) = rand_bytes(&mut nonce){
        eprintln!("[ERROR] fucking error in the error handling logit, fuxk. {}", e.to_string());
        return;
    }

    let mut package: Vec<u8> = Vec::new();
    package.push(255);
    package.extend_from_slice(error.as_bytes());

    let encrypted_response: Vec<u8> = match symm_encrypt(&package, encryption_key, &nonce){
        Ok(val) => val,
        Err(e) => {
            eprintln!("[ERROR] fucking error in the error handling logit, fuxk. {} from {}", e.to_string(), addr.to_string());
            return;
        }
    };

    package = Vec::new();
    package.extend_from_slice(&nonce);
    package.extend(&encrypted_response);

    if let Err(e) = sock.send_to(&package, addr) {
        eprintln!("[ERROR] fucking error in the error handling logit, fuxk. {} from {}", e.to_string(), addr.to_string());
    }

}

fn send_reply(sock: &UdpSocket, addr: SocketAddr, data: &[u8], encryption_key: &[u8;32]){

    let mut nonce = [0;12];
    if let Err(e) = rand_bytes(&mut nonce){
        eprintln!("[ERROR] send reply. {}", e.to_string());
        return;
    }

    let mut package: Vec<u8> = Vec::new();
    package.push(0);
    package.extend_from_slice(data);

    let encrypted_response: Vec<u8> = match symm_encrypt(&package, encryption_key, &nonce){
        Ok(val) => val,
        Err(e) => {
            eprintln!("[ERROR] send reply {} from {}", e.to_string(), addr.to_string());
            return;
        }
    };

    package = Vec::new();
    package.extend_from_slice(&nonce);
    package.extend(&encrypted_response);

    if let Err(e) = sock.send_to(&package, addr){
        eprintln!("[ERROR] send reply {} from {}", e.to_string(), addr.to_string());
    }

}