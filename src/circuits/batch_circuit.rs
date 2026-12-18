use anyhow::Result;
use plonky2::field::types::Field;
use plonky2::iop::target::Target;
use plonky2::iop::witness::{PartialWitness, WitnessWrite};
use plonky2::plonk::circuit_builder::CircuitBuilder;
use plonky2::plonk::circuit_data::CircuitData;
use plonky2::plonk::proof::ProofWithPublicInputs;
use plonky2::plonk::prover::prove;
use plonky2::util::serialization::gate_serialization::log::Level;
use plonky2::util::timing::TimingTree;
use crate::config::*;

#[derive(Clone, Debug)]
pub struct Account {
    limbs: Vec<[Target; 5]>,
    asset_balances: Vec<Target>,
    equity: Target,
}

#[derive(Debug)]
pub struct BatchCircuit {
    asset_prices_target: Vec<Target>,
    account_targets: Vec<Account>,
    nonces: Vec<Target>,
    pub circuit_data: CircuitData<F, C, D>,
}

impl BatchCircuit {
    pub fn new(asset_count: usize) -> BatchCircuit {
        let config = BATCH_CIRCUIT_CONFIG;
        let mut builder = CircuitBuilder::<F, D>::new(config);

        // create a circuit that takes BATCH_SIZE inputs and check these constraints
        // --> Calculate account equity (sum of "asset * price")
        // --> Constraint account equity non-negativity
        // --> Calculate sum of all assets of all accounts

        let mut accounts: Vec<Account> = Vec::new();

        let asset_prices_target = builder.add_virtual_targets(asset_count);

        // lookup tables for the balance limbs: 12 bits each, and a smaller top limb
        let lut12 = builder.add_lookup_table_from_fn(|_| 0, &(0..1u16 << 12).collect::<Vec<_>>());
        let lut_top = builder.add_lookup_table_from_fn(|_| 0, &(0..1u16 << (MAX_ACCOUNT_BALANCE_BITS - 47)).collect::<Vec<_>>());
        let base = F::from_canonical_u64(1 << 12);

        // create targets for each leaf
        // CONSTRAINT: check if not overflowing
        // MAX_ACCOUNT_BALANCE is calculated based on the number of users in a batch circuit
        // and the max possible integer value (we use 2^62)
        // each balance enters as 5 limbs checked by lookup, with balance = limbs - 2^BITS,
        // so it is in [-2^BITS, 2^BITS) by construction
        for _ in 0..BATCH_SIZE {
            let limbs: Vec<[Target; 5]> = (0..asset_count).map(|_| builder.add_virtual_target_arr::<5>()).collect();
            let asset_balances = limbs.iter().map(|l| {
                for limb in &l[..4] { builder.add_lookup_from_index(*limb, lut12); }
                builder.add_lookup_from_index(l[4], lut_top);
                let shifted = l.iter().rev().skip(1).fold(l[4], |acc, limb| builder.mul_const_add(base, acc, *limb));
                builder.add_const(shifted, -F::from_canonical_u64(1 << MAX_ACCOUNT_BALANCE_BITS))
            }).collect();
            accounts.push(Account { limbs, asset_balances, equity: builder.zero() });
        }

        // prices < 2^32, so a sum of limb * price cannot wrap the field
        assert!(asset_count < 1 << (67 - MAX_ACCOUNT_BALANCE_BITS), "equity bounds do not hold for this many assets");
        let mut price_sum = builder.zero();
        for price in &asset_prices_target {
            builder.range_check(*price, 32);
            price_sum = builder.add(price_sum, *price);
        }
        // the top limb carries the 2^BITS shift of every balance: 2^BITS = 2^(BITS - 48) * 2^48
        let offset = builder.mul_const(F::from_canonical_u64(1 << (MAX_ACCOUNT_BALANCE_BITS - 48)), price_sum);

        // create the non-negativy constraint
        for account in &mut accounts {
            // equity from the top limb down: equity = 2^12 * equity + sum(limb * price)
            // partial results are kept in [-2^51, 2^51), so no step can wrap
            for m in (0..5).rev() {
                let mut limb_sum = account.limbs.iter().zip(&asset_prices_target)
                    .fold(builder.zero(), |acc, (l, price)| builder.mul_add(l[m], *price, acc));
                if m == 4 { limb_sum = builder.sub(limb_sum, offset); }
                account.equity = builder.mul_const_add(base, account.equity, limb_sum);
                if m > 0 && m < 4 {
                    let shifted = builder.add_const(account.equity, F::from_canonical_u64(1 << 51));
                    builder.range_check(shifted, 52);
                }
            }
            builder.range_check(account.equity, 60);
        }

        
        // calculate the sum of all assets of all accounts
        let total_asset_values = builder.add_virtual_targets(asset_count);

        for (i, total_value) in total_asset_values.iter().enumerate().take(asset_count) {
            let mut sum = builder.zero();
            for account in &accounts {
                sum = builder.add(account.asset_balances[i], sum);
            }
            builder.connect(sum, *total_value);
        }

        // leaf hashes are computed in-circuit from the same balances that are summed (plus a nonce)
        let nonces = builder.add_virtual_targets(BATCH_SIZE);
        let leaf_hashes: Vec<_> = accounts.iter().zip(&nonces)
            .map(|(account, nonce)| builder.hash_n_to_hash_no_pad::<H>([account.asset_balances.as_slice(), &[*nonce]].concat()))
            .collect();

        // calculate root hash by concatenating all leaf hashes
        let concat_hashes = leaf_hashes.iter().fold(Vec::new(), |mut acc, hash| {
            acc.push(hash.elements[0]);
            acc.push(hash.elements[1]);
            acc.push(hash.elements[2]);
            acc.push(hash.elements[3]);
            acc
        });

        let root_hash = builder.hash_n_to_hash_no_pad::<H>(concat_hashes);

        // register the public inputs
        builder.register_public_inputs(&total_asset_values); // sum of all assets of BATCH_SIZE accounts
        builder.register_public_inputs(&asset_prices_target);
        builder.register_public_inputs(&root_hash.elements);

        let circuit = builder.build::<C>();

        BatchCircuit {
            asset_prices_target,
            nonces,
            account_targets: accounts,
            circuit_data: circuit,
        }
    }

    // balance + 2^BITS as 4 limbs of 12 bits and a top limb (out of range overflows the top limb)
    fn limbs(balance: i64) -> [F; 5] {
        let shifted = balance as i128 + (1 << MAX_ACCOUNT_BALANCE_BITS);
        std::array::from_fn(|m| F::from_noncanonical_i64(if m < 4 { (shifted >> (12 * m)) & 0xfff } else { shifted >> 48 } as i64))
    }

    pub fn prove_batch_circuit(
        &self,
        asset_prices: &[u64],
        accounts: &[Vec<i64>],
        nonces: &[u64],
    ) -> Result<ProofWithPublicInputs<F, C, D>> {
        let mut pw = PartialWitness::<F>::new();

        // check if accounts length is equal to BATCH_SIZE
        assert!(
            accounts.len() == BATCH_SIZE,
            "The number of accounts must be equal to BATCH_SIZE"
        );

        // convert the asset prices to Numeric Field
        let asset_prices: Vec<F> = asset_prices
            .iter()
            .map(|&p| F::from_canonical_u64(p))
            .collect();

        // set the asset prices
        pw.set_target_arr(&self.asset_prices_target, asset_prices.as_slice())?;

        // set account targets
        for (account, balances) in self.account_targets.iter().zip(accounts) {
            for (targets, balance) in account.limbs.iter().zip(balances) {
                pw.set_target_arr(targets, &Self::limbs(*balance))?;
            }
        }

        // set nonces
        for (i, nonce) in self.nonces.iter().enumerate() {
            pw.set_target(*nonce, F::from_canonical_u64(nonces[i]))?;
        }

        let mut timing = TimingTree::new("prove", Level::Trace);
        let proof = prove::<F, C, D>(
            &self.circuit_data.prover_only,
            &self.circuit_data.common,
            pw,
            &mut timing,
        )?;

        timing.print();

        Ok(proof)
    }

    pub fn prove_empty(&self, asset_prices: &[u64]) -> ProofWithPublicInputs<F, C, D> {
        let mut pw = PartialWitness::<F>::new();

        // convert asset_prices to Field vector and set the asset prices
        let asset_prices: Vec<F> = asset_prices
            .iter()
            .map(|&p| F::from_canonical_u64(p))
            .collect();
        pw.set_target_arr(&self.asset_prices_target, &asset_prices).unwrap();

        // set account targets
        for targets in self.account_targets.iter().flat_map(|account| &account.limbs) {
            pw.set_target_arr(targets, &Self::limbs(0)).unwrap();
        }

        // set nonces
        for nonce in self.nonces.iter() {
            pw.set_target(*nonce, F::ZERO).unwrap();
        }

        let mut timing = TimingTree::new("prove empty batch", Level::Trace);
        let proof = prove::<F, C, D>(
            &self.circuit_data.prover_only,
            &self.circuit_data.common,
            pw,
            &mut timing,
        ).unwrap();

        timing.print();

        proof
    }

    // Verify a proof
    pub fn verify_batch_circuit(
        &self,
        proof: ProofWithPublicInputs<F, C, D>,
    ) -> Result<()> {
    
        let res = self.circuit_data.verify(proof);

        if res.is_err() {
            panic!("Verification failed");
        }

        Ok(())
    }
    
    // final balances public input
    pub fn get_final_balances_offset(asset_count: usize) -> std::ops::Range<usize> {
        let start = 0;
        let end = asset_count;
        start..end
    }

    // asset prices
    pub fn get_asset_prices_offset(asset_count: usize) -> std::ops::Range<usize> {
        // after the root hash
        let start = asset_count;
        let end = asset_count*2;
        start..end
    }

    // root hash public input
    pub fn get_root_hash_offset(asset_count: usize) -> std::ops::Range<usize> {
        let start = asset_count*2;
        let end = start + 4;
        start..end
    }
}
