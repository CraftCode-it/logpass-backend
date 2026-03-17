use ark_bn254::Fr;
use ark_ff::{Field, PrimeField};
use ark_r1cs_std::{
    alloc::AllocVar,
    boolean::Boolean,
    eq::EqGadget,
    fields::{fp::FpVar, FieldVar},
    R1CSVar,
};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};

/// Commitment constant for algebraic binding: commitment = user_hash + result * BINDING_CONST
pub const BINDING_CONST: u64 = 997;

/// AgeVerificationCircuit proves:
///   1. commitment = user_hash + result_field * 997  (algebraic commitment)
///   2. result_field is boolean (0 or 1)
///   3. expiry_timestamp > current_timestamp  (not expired)
///
/// Public inputs:  [commitment, current_timestamp]
/// Private inputs: [user_hash, result_field, expiry_timestamp]
#[derive(Clone)]
pub struct AgeVerificationCircuit {
    pub user_hash: Option<Fr>,
    pub result_field: Option<Fr>,
    pub expiry_timestamp: Option<Fr>,
    pub commitment: Option<Fr>,
    pub current_timestamp: Option<Fr>,
}

impl AgeVerificationCircuit {
    pub fn new(
        user_hash: Fr,
        result_field: Fr,
        expiry_timestamp: Fr,
        commitment: Fr,
        current_timestamp: Fr,
    ) -> Self {
        Self {
            user_hash: Some(user_hash),
            result_field: Some(result_field),
            expiry_timestamp: Some(expiry_timestamp),
            commitment: Some(commitment),
            current_timestamp: Some(current_timestamp),
        }
    }

    pub fn empty() -> Self {
        Self {
            user_hash: None,
            result_field: None,
            expiry_timestamp: None,
            commitment: None,
            current_timestamp: None,
        }
    }
}

impl ConstraintSynthesizer<Fr> for AgeVerificationCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        // Public inputs
        let commitment_var = FpVar::new_input(cs.clone(), || {
            self.commitment.ok_or(SynthesisError::AssignmentMissing)
        })?;
        let current_ts_var = FpVar::new_input(cs.clone(), || {
            self.current_timestamp.ok_or(SynthesisError::AssignmentMissing)
        })?;

        // Private witnesses
        let user_hash_var = FpVar::new_witness(cs.clone(), || {
            self.user_hash.ok_or(SynthesisError::AssignmentMissing)
        })?;
        let result_var = FpVar::new_witness(cs.clone(), || {
            self.result_field.ok_or(SynthesisError::AssignmentMissing)
        })?;
        let expiry_ts_var = FpVar::new_witness(cs.clone(), || {
            self.expiry_timestamp.ok_or(SynthesisError::AssignmentMissing)
        })?;

        // --- Gadget 1: CommitmentProof ---
        // commitment == user_hash + result_field * BINDING_CONST
        let binding_const = FpVar::new_constant(cs.clone(), Fr::from(BINDING_CONST))?;
        let computed_commitment = &user_hash_var + &(&result_var * &binding_const);
        commitment_var.enforce_equal(&computed_commitment)?;

        // --- Gadget 2: BooleanResultProof ---
        // result_field * (result_field - 1) == 0  =>  result is 0 or 1
        let one = FpVar::new_constant(cs.clone(), Fr::from(1u64))?;
        let result_minus_one = &result_var - &one;
        let product = &result_var * &result_minus_one;
        let zero_var = FpVar::new_constant(cs.clone(), Fr::from(0u64))?;
        product.enforce_equal(&zero_var)?;

        // --- Gadget 3: ExpiryProof ---
        // expiry_timestamp > current_timestamp
        // diff = expiry - current, must be positive and fit in 64 bits
        let diff = &expiry_ts_var - &current_ts_var;
        let diff_val = diff.value().unwrap_or(Fr::from(1u64));
        let diff_u64: u64 = {
            let repr = diff_val.into_bigint();
            repr.0[0]
        };

        // 64-bit range proof via bit decomposition
        let mut bits = Vec::new();
        for i in 0..64 {
            let bit = Boolean::new_witness(cs.clone(), || {
                Ok((diff_u64 >> i) & 1 == 1)
            })?;
            bits.push(bit);
        }

        let mut reconstructed = FpVar::zero();
        let mut power_of_two = FpVar::new_constant(cs.clone(), Fr::from(1u64))?;
        let two = FpVar::new_constant(cs.clone(), Fr::from(2u64))?;
        for bit in &bits {
            let bit_fp = FpVar::from(bit.clone());
            reconstructed = &reconstructed + &(&bit_fp * &power_of_two);
            power_of_two = &power_of_two * &two;
        }
        diff.enforce_equal(&reconstructed)?;

        // diff > 0: sum of all bits must be non-zero
        // We enforce diff != 0 by providing diff_inv as witness and checking diff * diff_inv == 1
        let diff_inv = FpVar::new_witness(cs.clone(), || {
            let d = self.expiry_timestamp.unwrap_or(Fr::from(1u64))
                - self.current_timestamp.unwrap_or(Fr::from(0u64));
            d.inverse().ok_or(SynthesisError::AssignmentMissing)
        })?;
        let should_be_one = &diff * &diff_inv;
        let one_const = FpVar::new_constant(cs.clone(), Fr::from(1u64))?;
        should_be_one.enforce_equal(&one_const)?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_relations::r1cs::ConstraintSystem;

    #[test]
    fn test_valid_adult_proof() {
        let user_hash = Fr::from(123456789u64);
        let result_field = Fr::from(1u64);
        let commitment = user_hash + result_field * Fr::from(BINDING_CONST);
        let current_ts = Fr::from(1710000000u64);
        let expiry_ts = Fr::from(1710000000u64 + 86400 * 90);

        let circuit = AgeVerificationCircuit::new(
            user_hash, result_field, expiry_ts, commitment, current_ts,
        );

        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();
        assert!(cs.is_satisfied().unwrap());
        println!("Constraints: {}", cs.num_constraints());
    }

    #[test]
    fn test_valid_minor_proof() {
        let user_hash = Fr::from(987654321u64);
        let result_field = Fr::from(0u64);
        let commitment = user_hash + result_field * Fr::from(BINDING_CONST);
        let current_ts = Fr::from(1710000000u64);
        let expiry_ts = Fr::from(1710000000u64 + 86400 * 90);

        let circuit = AgeVerificationCircuit::new(
            user_hash, result_field, expiry_ts, commitment, current_ts,
        );

        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();
        assert!(cs.is_satisfied().unwrap());
    }

    #[test]
    fn test_invalid_non_boolean_result() {
        let user_hash = Fr::from(123456789u64);
        let result_field = Fr::from(2u64);
        let commitment = user_hash + result_field * Fr::from(BINDING_CONST);
        let current_ts = Fr::from(1710000000u64);
        let expiry_ts = Fr::from(1710000000u64 + 86400 * 90);

        let circuit = AgeVerificationCircuit::new(
            user_hash, result_field, expiry_ts, commitment, current_ts,
        );

        let cs = ConstraintSystem::<Fr>::new_ref();
        circuit.generate_constraints(cs.clone()).unwrap();
        assert!(!cs.is_satisfied().unwrap());
    }

    #[test]
    fn test_expired_credential() {
        let user_hash = Fr::from(123456789u64);
        let result_field = Fr::from(1u64);
        let commitment = user_hash + result_field * Fr::from(BINDING_CONST);
        let current_ts = Fr::from(1710000000u64 + 86400 * 100);
        let expiry_ts = Fr::from(1710000000u64 + 86400 * 90);

        let circuit = AgeVerificationCircuit::new(
            user_hash, result_field, expiry_ts, commitment, current_ts,
        );

        let cs = ConstraintSystem::<Fr>::new_ref();
        let result = circuit.generate_constraints(cs.clone());
        if result.is_ok() {
            assert!(!cs.is_satisfied().unwrap());
        }
    }
}
