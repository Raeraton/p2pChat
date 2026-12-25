use std::{collections::HashMap, net::SocketAddr, string::FromUtf8Error, time::SystemTime};

use crate::database::DatabaseError::NoUserLoggedInOnThisAddr;


pub struct ConnectionInfo{
    pub addr: SocketAddr,
    pub encryption_key: [u8;32],
    last_time_pinged: SystemTime,
}

impl ConnectionInfo{
    fn new(addr: SocketAddr, encryption_key: [u8;32]) -> ConnectionInfo {
        ConnectionInfo { addr: addr, encryption_key: encryption_key, last_time_pinged: SystemTime::now() }
    }

    fn ping(&mut self){
        self.last_time_pinged = SystemTime::now();
    }
}

pub struct User{
    pub name: String,
    passkey: [u8;32],
    pub connection: Option<ConnectionInfo>
}

impl User{
    pub fn new(name: &[u8], passkey: [u8;32]) -> Result<User, FromUtf8Error> {
        Ok(User{
            name: String::from_utf8(name.to_vec())?,
            passkey: passkey.clone(),
            connection: None
        })
    }

    pub fn passkey_is_correct(&self, passkey: &[u8;32]) -> bool {
        return self.passkey == *passkey;
    }

    fn ping(&mut self) {
        self.connection.as_mut().expect("User ping - must be some").ping();
    }
}

pub struct Database {
    users: Vec<User>,
    name_user_table: HashMap<String, usize>,
    addr_user_table: HashMap<SocketAddr, usize>,
}

impl Database {
    pub fn new() -> Database {
        Database { users: vec![], name_user_table: HashMap::new(), addr_user_table: HashMap::new() }
    }

    fn find_user_index_by_name(&self, name: String) -> Result<usize, DatabaseError>{
        match self.name_user_table.get(&name) {
            Some(val) => Ok(*val),
            None => return Err(DatabaseError::NoUserExistWithName(name))
        }
    }

    fn find_user_index_by_addr(&self, addr: &SocketAddr) -> Result<usize, DatabaseError> {
        match self.addr_user_table.get(&addr){
            Some(val) => Ok(*val),
            None => {
                return Err(DatabaseError::NoUserLoggedInOnThisAddr(*addr));
            }
        }
    }

    fn clean_up(&mut self){

        let now = SystemTime::now();

        let mut to_disconnect = Vec::new();

        self.addr_user_table
            .iter()
            .for_each( |(_, index)|{

                let c = self.users[*index].connection
                    .as_ref()
                    .expect("clean_up must be some if inside the addrmap");

                if let Ok(dur) = now.duration_since(c.last_time_pinged) && dur.as_secs() > 10 {
                    to_disconnect.push(c.addr);
                }

            } );
        
        to_disconnect.iter().for_each(|addr|{
            let index = self.addr_user_table.remove(addr)
                .expect("clean_up must be some if inside the addrmap");
            self.users[index].connection = None;
        });

    }

    pub fn register_user(&mut self, name: &[u8], passkey: [u8;32] ) -> Result<(), DatabaseError>{

        let user = User::new(name, passkey)?;

        if let Some(_) = self.name_user_table.get(&user.name){
            return Err(DatabaseError::NameAlreadyInUse(user.name))
        }

        let index = self.users.len();
        self.name_user_table.insert(user.name.clone(), index);
        self.users.push(user);

        Ok(())
    }

    pub fn login(&mut self, name: &[u8], passkey: [u8;32], addr: SocketAddr, encryption_key: [u8;32]) -> Result<(), DatabaseError>{
        
        let name =  String::from_utf8(name.to_vec())?;

        let index = self.find_user_index_by_name(name)?;

        if ! self.users[index].passkey_is_correct(&passkey) {
            return Err(DatabaseError::WrongPasskey);
        }

        self.users[index].connection = Some(ConnectionInfo::new(addr, encryption_key));
        self.addr_user_table.insert(addr, index);

        Ok(())
    }

    pub fn get_user_by_addr(&self, addr: &SocketAddr) -> Result<&User, DatabaseError> {
        let index = self.find_user_index_by_addr(addr)?;
        Ok(&self.users[index])
    }

    pub fn ping_user_by_addr(&mut self, addr: &SocketAddr) -> Result<(), DatabaseError>{
        let index = self.find_user_index_by_addr(addr)?;
        self.users[index].ping();
        Ok(())
    }

    pub fn close_connection_by_addr(&mut self, addr: &SocketAddr) -> Result<(), DatabaseError> {
        if let Some(index) = self.addr_user_table.remove(addr) {
            self.users[index].connection = None;
            return Ok(());
        }
        // unortodox módon a success ág a kiugró ás és az error a fin ág
        Err(NoUserLoggedInOnThisAddr(*addr))
    }

    pub fn get_online_users_names(&self) -> Vec<[u8;32]> {
        let mut users = Vec::with_capacity(self.addr_user_table.len());

        self.addr_user_table
            .iter()
            .for_each( | (_, index) | {
                let mut name_buf = [0;32];
                name_buf.copy_from_slice(self.users[*index].name.as_bytes());
                users.push(name_buf);
            } );

        users
    }

}

#[derive(Debug)]
pub enum DatabaseError {
    NameAlreadyInUse(String),
    FromUtf8,
    WrongPasskey,
    NoUserExistWithName(String),
    NoUserLoggedInOnThisAddr(SocketAddr)
}

impl From<FromUtf8Error> for DatabaseError {
    fn from(_: FromUtf8Error) -> Self {
        DatabaseError::FromUtf8
    }
}

impl DatabaseError {
    pub fn to_string(&self) -> String {
        match self {
            DatabaseError::NameAlreadyInUse(name) => String::from("username already in use ") + name,
            DatabaseError::FromUtf8 => String::from("cannot decode bytes to utf-8"),
            DatabaseError::WrongPasskey => String::from("passkey is not correct"),
            DatabaseError::NoUserExistWithName(name) => String::from("user not exists ") + name,
            DatabaseError::NoUserLoggedInOnThisAddr(addr) => String::from("no user logged in with this addr ") + &addr.to_string()
        }
    }
}