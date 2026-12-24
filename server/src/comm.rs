use std::{net::UdpSocket};

use openssl::{pkey::Private, rsa::{Rsa}};

use crate::{database::{Database}, handle::handle_client_package};


pub fn recv_conn( socket: &UdpSocket, private_key: &Rsa<Private>, database: &mut Database ) {

    let mut buff = [0;2048];

    let (len, addr) = match socket.recv_from(&mut buff) {
        Ok(values) => values,
        Err(err) => {
            eprintln!("recving error {}", err.to_string());
            return;
        }
    };

    handle_client_package( socket, addr, &buff[..len], private_key, database);

}

