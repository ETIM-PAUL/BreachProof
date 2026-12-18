#![no_std]
use soroban_sdk::{contract, contractimpl, vec, Env, String, Vec};

#[contract]
pub struct Hello;

#[contractimpl]
impl Hello {
    pub fn hello(env: Env, to: String) -> Vec<String> {
        vec![&env, String::from_str(&env, "Hello"), to]
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn hello_works() {
        let env = Env::default();
        let id = env.register(Hello, ());
        let client = HelloClient::new(&env, &id);
        let out = client.hello(&String::from_str(&env, "Dev"));
        assert_eq!(
            out,
            vec![&env, String::from_str(&env, "Hello"), String::from_str(&env, "Dev")]
        );
    }
}
