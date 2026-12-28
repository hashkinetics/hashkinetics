use crate::prelude::*;

use crate::types::ConsensusMsg;

pub async fn verify_signature<Ctx>(
    co: &Co<Ctx>,
    signed_msg: SignedMessage<Ctx, ConsensusMsg<Ctx>>,
    validator: &Ctx::Validator,
) -> Result<bool, Error<Ctx>>
where
    Ctx: Context,
{
    let valid = perform!(co,
        Effect::VerifySignature(signed_msg, validator.public_key().clone(), Default::default()),
        Resume::SignatureValidity(valid) => valid
    );

    Ok(valid)
}

// HK: the driver asks for its votes through `try_sign_vote`; this form is kept for a caller
// that cannot go on without the signature.
#[allow(dead_code)]
pub async fn sign_vote<Ctx>(co: &Co<Ctx>, vote: Ctx::Vote) -> Result<SignedVote<Ctx>, Error<Ctx>>
where
    Ctx: Context,
{
    let signed_vote = perform!(co,
        Effect::SignVote(vote, Default::default()),
        Resume::SignedVote(signed_vote) => signed_vote
    );

    Ok(signed_vote)
}

pub async fn sign_proposal<Ctx>(
    co: &Co<Ctx>,
    proposal: Ctx::Proposal,
) -> Result<SignedProposal<Ctx>, Error<Ctx>>
where
    Ctx: Context,
{
    let signed_proposal = perform!(co,
        Effect::SignProposal(proposal, Default::default()),
        Resume::SignedProposal(signed_proposal) => signed_proposal
    );

    Ok(signed_proposal)
}

/// HK: ask this node's signer for the signature of a vote, for a caller that goes on without
/// it when the signer gives none.
///
/// `Ok(Some(signed_vote))`: the signer signed (the effect was resumed with the signed vote).
/// `Ok(None)`: the signer gave no signature for this request (the effect was resumed with
/// [`Resume::Continue`]); nothing was signed, and the caller leaves out the steps that need
/// the signed vote. Any other resume value is [`Error::UnexpectedResume`].
pub async fn try_sign_vote<Ctx>(
    co: &Co<Ctx>,
    vote: Ctx::Vote,
) -> Result<Option<SignedVote<Ctx>>, Error<Ctx>>
where
    Ctx: Context,
{
    match co
        .yield_(Effect::SignVote(vote, Default::default()))
        .await
    {
        Resume::SignedVote(signed_vote) => Ok(Some(signed_vote)),
        Resume::Continue => Ok(None),
        resume => Err(Error::UnexpectedResume(
            resume,
            "Resume::SignedVote(signed_vote) | Resume::Continue",
        )),
    }
}

/// HK: ask this node's signer for the signature of a proposal, for a caller that goes on
/// without it when the signer gives none. The answers are those of [`try_sign_vote`]:
/// `Ok(Some(signed_proposal))`, `Ok(None)` when the signer gave no signature, and
/// [`Error::UnexpectedResume`] for any other resume value.
pub async fn try_sign_proposal<Ctx>(
    co: &Co<Ctx>,
    proposal: Ctx::Proposal,
) -> Result<Option<SignedProposal<Ctx>>, Error<Ctx>>
where
    Ctx: Context,
{
    match co
        .yield_(Effect::SignProposal(proposal, Default::default()))
        .await
    {
        Resume::SignedProposal(signed_proposal) => Ok(Some(signed_proposal)),
        Resume::Continue => Ok(None),
        resume => Err(Error::UnexpectedResume(
            resume,
            "Resume::SignedProposal(signed_proposal) | Resume::Continue",
        )),
    }
}

pub async fn verify_commit_certificate<Ctx>(
    co: &Co<Ctx>,
    certificate: CommitCertificate<Ctx>,
    validator_set: Ctx::ValidatorSet,
    threshold_params: ThresholdParams,
) -> Result<Result<(), CertificateError<Ctx>>, Error<Ctx>>
where
    Ctx: Context,
{
    let result = perform!(co,
        Effect::VerifyCommitCertificate(certificate, validator_set, threshold_params, Default::default()),
        Resume::CertificateValidity(result) => result
    );

    Ok(result)
}

pub async fn verify_polka_certificate<Ctx>(
    co: &Co<Ctx>,
    certificate: PolkaCertificate<Ctx>,
    validator_set: Ctx::ValidatorSet,
    threshold_params: ThresholdParams,
) -> Result<Result<(), CertificateError<Ctx>>, Error<Ctx>>
where
    Ctx: Context,
{
    let result = perform!(co,
        Effect::VerifyPolkaCertificate(certificate, validator_set, threshold_params, Default::default()),
        Resume::CertificateValidity(result) => result
    );

    Ok(result)
}

pub async fn verify_round_certificate<Ctx>(
    co: &Co<Ctx>,
    certificate: RoundCertificate<Ctx>,
    validator_set: Ctx::ValidatorSet,
    threshold_params: ThresholdParams,
) -> Result<Result<(), CertificateError<Ctx>>, Error<Ctx>>
where
    Ctx: Context,
{
    let result = perform!(co,
        Effect::VerifyRoundCertificate(certificate, validator_set, threshold_params, Default::default()),
        Resume::CertificateValidity(result) => result
    );

    Ok(result)
}
