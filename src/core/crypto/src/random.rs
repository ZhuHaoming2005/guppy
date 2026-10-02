use crate::CryptoError;
use ring::rand::{SecureRandom, SystemRandom};
use types::BootId;

pub fn generate_boot_id() -> Result<BootId, CryptoError> {
    let mut bytes = [0_u8; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| CryptoError::RandomFailure)?;
    let boot_id = BootId(bytes);
    if boot_id.is_zero() {
        return Err(CryptoError::RandomFailure);
    }
    Ok(boot_id)
}
