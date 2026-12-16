//! Login ceremonies: password, TOTP and recovery code, WebAuthn (passkeys, security keys and
//! break-glass), and logout.

use std::time::{Duration, Instant};

use tenko_core::{
    AuthStrength, MessageKey, ObjectRef, Principal, RequestCtx, Revision, SystemComponent, UserId,
    audit::{AuditAction, AuditDraft},
};
use tenko_store::{ReadViewExt, WriteBatch};

use super::{
    AuthService, DeviceMarks, LoginOutcome, NewSession, actions,
    guard::{Attempt, Slot, throttled},
    types::{
        CodeLogin, PasswordLogin, SecondFactorMethod, WebAuthnLoginFinish, WebAuthnLoginOptions,
        WebAuthnLoginStart,
    },
};
use crate::{
    challenge::{MAX_CODE_ATTEMPTS, Pending, StagedUse},
    error::AuthError,
    lockout::{LockoutMode, LockoutPolicy, ThrottleKey},
    model::{
        ALARMS, AlarmKind, AlarmRecord, CREDENTIAL_IDS, CREDENTIALS, Issued, PasswordKind, USERS,
        UserRecord,
    },
    password::{
        hash::{HashCost, HashStrength, hash_password, needs_rehash, verify_password},
        policy::{PasswordContext, normalize},
    },
    random, recovery,
    roles::satisfies,
    settings::{Profile, SecuritySettings},
    totp::{self, TotpParams},
    webauthn::{
        AssertionPolicy, CredentialDescriptor, StoredKey, UserVerification, WebAuthnError,
        assertion_credential_id,
    },
};

/// The rate limit of the break-glass account: it is never locked out (IAM-09).
fn break_glass_policy() -> LockoutPolicy {
    LockoutPolicy {
        mode: LockoutMode::ProgressiveDelay,
        free_attempts: 3,
        base_delay: Duration::from_secs(30),
        max_delay: Duration::from_secs(600),
        schedule: crate::lockout::Schedule::NONE,
        lock_after: 0,
        lock_duration: Duration::ZERO,
        reset_after: Duration::from_secs(3_600),
    }
}

fn break_glass_key(user: UserId) -> ThrottleKey {
    ThrottleKey::BreakGlass(user)
}

/// The Argon2id parameters for the settings: stronger under the Hardened profile.
pub(super) fn hash_strength(settings: &SecuritySettings) -> HashStrength {
    if settings.profile == Profile::Hardened {
        HashStrength::Hardened
    } else {
        HashStrength::Baseline
    }
}

/// The strength of a passkey login: a hardware key or a passkey with user verification,
/// otherwise a second factor only.
fn assertion_strength(user_verified: bool, hardware_key: bool) -> AuthStrength {
    if !user_verified {
        AuthStrength::PasswordTotp
    } else if hardware_key {
        AuthStrength::HardwareKey
    } else {
        AuthStrength::Passkey
    }
}

/// The second factors a password login must continue with: TOTP when enrolled, a passkey
/// when TOTP is enrolled or the password alone is below the required strength, and
/// recovery codes as a fallback for either.
fn second_factor_methods(
    user: &UserRecord,
    credentials: usize,
    first: AuthStrength,
    required: AuthStrength,
) -> Vec<SecondFactorMethod> {
    let mut methods = Vec::new();
    if user.totp.is_some() {
        methods.push(SecondFactorMethod::Totp);
    }
    if credentials > 0 && (user.totp.is_some() || !satisfies(first, required)) {
        methods.push(SecondFactorMethod::Webauthn);
    }
    if !methods.is_empty() && user.recovery_codes_left() > 0 {
        methods.push(SecondFactorMethod::Recovery);
    }
    methods
}

/// Whether an account signs in with a password: enabled, not break-glass, not a service
/// account, local, with a password. An account of an external directory has no local
/// password, whatever its record holds: it is refused as an unknown account is.
fn signs_in_with_password(user: &UserRecord) -> bool {
    !user.disabled
        && !user.break_glass
        && !user.is_service()
        && user.source.is_local()
        && user.password.is_some()
}

impl AuthService {
    /// After a correct password: rehashes with the current parameters when needed and flags
    /// a password that no longer meets the policy.
    async fn after_password(
        &self,
        view: &dyn tenko_store::ReadView,
        user: &UserRecord,
        stored: &crate::model::StoredPassword,
        normalized: zeroize::Zeroizing<String>,
        strength: HashStrength,
        settings: &SecuritySettings,
        now: tenko_core::Timestamp,
    ) -> Result<UserRecord, AuthError> {
        let mut updated = user.clone();
        if needs_rehash(&stored.hash, strength) {
            let candidate = normalized.clone();
            // A spent hashing budget postpones the rehash to a later sign-in rather than
            // refusing a correct password.
            match self
                .hashing(
                    HashCost::of_strength(strength),
                    Slot::trusted(),
                    move || hash_password(&candidate, strength),
                )
                .await
            {
                Ok(rehashed) => {
                    if let Some(password) = updated.password.as_mut() {
                        password.hash = rehashed?;
                    }
                }
                Err(AuthError::Throttled { .. }) => {}
                Err(error) => return Err(error),
            }
        }
        let host_name = view
            .get_typed(&crate::model::INSTALLATION, &())?
            .map(|(installation, _)| installation.host_name);
        // An administrator's secret is held to the administrator rule as well: an old
        // administrator PIN is to be changed, and the change ends in a password.
        let violations = settings.password_policy.check_for(
            normalized.as_str(),
            &PasswordContext {
                user_name: &user.name,
                display_name: Some(&user.display_name),
                host_name: host_name.as_deref(),
            },
            user.is_admin(),
        );
        if violations.is_empty() {
            // The secret meets the policy in force: a PIN from before the six-digit minimum
            // that is long enough is no longer reported as one to change.
            if let Some(password) = updated.password.as_mut()
                && password.policy_checked_at.is_none()
            {
                password.policy_checked_at = Some(now);
            }
        } else {
            updated.password_change_required = true;
        }
        // Whether the secret could serve an administrator, noted once it is seen to.
        if let Some(password) = updated.password.as_mut()
            && !password.admin_rule_met
            && settings
                .password_policy
                .check_for(
                    normalized.as_str(),
                    &PasswordContext {
                        user_name: &user.name,
                        display_name: Some(&user.display_name),
                        host_name: host_name.as_deref(),
                    },
                    true,
                )
                .is_empty()
        {
            password.admin_rule_met = true;
        }
        Ok(updated)
    }

    pub(super) fn stage_alarm(
        batch: &mut WriteBatch,
        ctx: &RequestCtx,
        kind: AlarmKind,
        user: Option<UserId>,
    ) -> Result<(), AuthError> {
        let message = match kind {
            AlarmKind::BreakGlassLogin => MessageKey::from_static("auth.alarm.break_glass_login"),
            AlarmKind::BreakGlassFailure => {
                MessageKey::from_static("auth.alarm.break_glass_failure")
            }
            AlarmKind::AccountLocked => MessageKey::from_static("auth.alarm.account_locked"),
            AlarmKind::SignInFailures => MessageKey::from_static("auth.alarm.sign_in_failures"),
            AlarmKind::PinExpired => MessageKey::from_static("auth.alarm.pin_expired"),
        };
        tracing::warn!(?kind, user = ?user, source = ?ctx.source_ip, "security alarm");
        batch.put_typed(
            &ALARMS,
            &uuid::Uuid::now_v7(),
            &AlarmRecord {
                at: ctx.now,
                kind,
                message,
                user,
                source_ip: ctx.source_ip,
            },
        )?;
        Ok(())
    }

    fn find_user_versioned(
        view: &dyn tenko_store::ReadView,
        name: &str,
    ) -> Result<Option<(UserRecord, Revision)>, AuthError> {
        let Some((id, _)) =
            view.get_typed(&crate::model::USER_NAMES, &UserRecord::name_key(name))?
        else {
            return Ok(None);
        };
        Ok(view.get_typed(&USERS, &id)?)
    }

    /// `POST /auth/login/password` (IAM-03, IAM-05).
    ///
    /// # Errors
    ///
    /// [`AuthError::Throttled`] before any verification while the throttle holds,
    /// [`AuthError::InvalidCredentials`] for any wrong or unknown credential.
    pub async fn login_password(
        &self,
        ctx: &RequestCtx,
        user_agent: Option<&str>,
        request: &PasswordLogin,
    ) -> Result<LoginOutcome, AuthError> {
        self.login_password_from(ctx, user_agent, &DeviceMarks::default(), request)
            .await
    }

    /// [`AuthService::login_password`] from a browser that carries `marks`: the mark of a
    /// known device of the account passes the account-wide delay, and a completed sign-in
    /// renews it.
    ///
    /// # Errors
    ///
    /// As [`AuthService::login_password`].
    #[allow(
        clippy::disallowed_methods,
        reason = "it writes a sign-in's marked batch"
    )]
    pub async fn login_password_from(
        &self,
        ctx: &RequestCtx,
        user_agent: Option<&str>,
        marks: &DeviceMarks,
        request: &PasswordLogin,
    ) -> Result<LoginOutcome, AuthError> {
        let settings = self.settings();
        let view = self.view().await?;
        let found = Self::find_user_versioned(view.as_ref(), &request.user_name)?;
        // Every check before the hash treats a known and an unknown name alike: the keys
        // are the name as typed and the client's network, and a stored lock is found by
        // that name whether an account carries it or not.
        let user = found.as_ref().map(|(user, _)| user);
        let attempt = self.attempt_from(view.as_ref(), &request.user_name, user, ctx, marks)?;
        let turn = self.check_attempt(view.as_ref(), &attempt, ctx.now)?;
        let slot = Slot::sign_in(ctx.source_ip, attempt.exempt());

        let normalized = normalize(request.password.expose());
        let strength = hash_strength(&settings);
        let Some((user, revision)) = found.filter(|(user, _)| signs_in_with_password(user)) else {
            let dummy = self
                .dummy_verification(normalized.clone(), strength, slot)
                .await;
            self.turn_back_if_refused(&attempt, turn, dummy)?;
            return Err(self
                .login_failed(ctx, &attempt, None, actions::LOGIN_PASSWORD)
                .await);
        };
        let Some(stored) = user.password.clone() else {
            return Err(AuthError::InvalidCredentials);
        };
        let candidate = normalized.clone();
        let hash = stored.hash.clone();
        let cost = HashCost::of_hash(&hash);
        let started = Instant::now();
        // The gate charges what an unknown name would cost, whatever this hash costs, so
        // whether an attempt fits the budget does not tell a known name from an unknown one.
        let hashed = self
            .hashing(self.dummy_cost(strength), slot, move || {
                verify_password(&candidate, &hash)
            })
            .await;
        let verified = self.turn_back_if_refused(&attempt, turn, hashed)?;
        // A stored hash weaker than the dummy's answers no sooner than an unknown name.
        self.pad_to_dummy(started, cost, strength).await;
        // A PIN from before the six-digit minimum whose period ended without a sign-in that
        // confirmed it answers like a wrong one: hashed, counted and audited alike.
        if !verified?
            || Self::pin_expired(view.as_ref(), &stored, &settings, attempt.guarded, ctx.now)?
        {
            return Err(self
                .login_failed(
                    ctx,
                    &attempt,
                    Some((&user, revision)),
                    actions::LOGIN_PASSWORD,
                )
                .await);
        }
        // A correct password alone does not clear the account's failures: a second factor
        // may follow, and its wrong codes count toward the same lock (IAM-05). The counter
        // clears when the login completes.

        let updated = self
            .after_password(
                view.as_ref(),
                &user,
                &stored,
                normalized,
                strength,
                &settings,
                ctx.now,
            )
            .await?;
        let first = match stored.kind {
            PasswordKind::Pin => AuthStrength::Pin,
            PasswordKind::Password => AuthStrength::Password,
        };
        let credentials = Self::user_credentials(view.as_ref(), user.id)?.len();
        let methods = second_factor_methods(&user, credentials, first, self.required_for(&user));

        let mut batch = WriteBatch::completed_sign_in(user.id, ctx.now);
        batch.request = Some(ctx.request);
        // Only a changed record is written, so concurrent logins of one account do not
        // conflict over the user row.
        if updated != user {
            batch.expect_typed(&USERS, &user.id, Some(revision));
            batch.put_typed(&USERS, &user.id, &updated)?;
        }
        if !methods.is_empty() {
            // The password was right and a second factor follows: its turn goes back, and
            // every code of the challenge takes a turn of its own.
            self.give_back_turn(&attempt, turn);
            return self
                .open_second_factor(ctx, batch, &updated, first, methods)
                .await;
        }
        let (secret, record) = self.stage_session(
            &mut batch,
            &self.settings(),
            &updated,
            first,
            ctx.now,
            ctx.source_ip,
            user_agent,
            false,
        )?;
        batch.audit(Self::audit(
            actions::LOGIN_PASSWORD,
            vec![ObjectRef::from(user.id), ObjectRef::from(record.id)],
            ctx,
        ));
        let session = self
            .complete_login(batch, &updated, secret, record, Some(marks))
            .await?;
        self.attempt_succeeded(&attempt, ctx.now);
        Ok(LoginOutcome::Session(session))
    }

    /// Records the password step and opens the second-factor challenge.
    async fn open_second_factor(
        &self,
        ctx: &RequestCtx,
        mut batch: WriteBatch,
        user: &UserRecord,
        first: AuthStrength,
        methods: Vec<SecondFactorMethod>,
    ) -> Result<LoginOutcome, AuthError> {
        batch.audit(
            Self::audit(actions::LOGIN_PASSWORD, vec![ObjectRef::from(user.id)], ctx)
                .with_context("second_factor", "required"),
        );
        self.commit(batch).await?;
        let challenge_id = self.ceremonies.open(
            Pending::SecondFactor {
                user: user.id,
                first,
                attempts: 0,
                generation: user.sessions_generation,
            },
            ctx.now,
            self.store.status().revision,
        )?;
        Ok(LoginOutcome::SecondFactor {
            challenge_id,
            methods,
        })
    }

    /// Takes a second-factor challenge and loads its user. The challenge is refused when
    /// the store records it as used; the returned [`StagedUse`] goes into the batch that
    /// completes the login. The lock checks of the password step hold here too (the waits,
    /// the account-wide delay and the stored lock), so a challenge opened before a lock
    /// cannot go on guessing codes.
    async fn second_factor(
        &self,
        ctx: &RequestCtx,
        challenge_id: &str,
        marks: &DeviceMarks,
    ) -> Result<(Pending, StagedUse, UserRecord, Revision, Attempt), AuthError> {
        let view = self.view().await?;
        let (pending, staged) =
            self.ceremonies
                .take_staged(challenge_id, ctx.now, view.as_ref())?;
        let Pending::SecondFactor {
            user, generation, ..
        } = &pending
        else {
            return Err(AuthError::ChallengeInvalid);
        };
        let (user, revision) = Self::load_user(view.as_ref(), *user)?;
        // The password it followed belongs to access that has ended since.
        if !user.admits(Issued::Session(*generation)) {
            return Err(AuthError::ChallengeInvalid);
        }
        if user.disabled || user.break_glass {
            return Err(AuthError::InvalidCredentials);
        }
        let attempt = self.attempt_from(view.as_ref(), &user.name, Some(&user), ctx, marks)?;
        // Every code takes a turn of the account-wide delay. A code held back keeps its
        // challenge until the challenge's own end, which this does not prolong.
        if let Err(error) = self.check_attempt(view.as_ref(), &attempt, ctx.now) {
            self.ceremonies.put_back_until(
                challenge_id.to_owned(),
                pending,
                staged.expires_at(),
                ctx.now,
            );
            return Err(error);
        }
        Ok((pending, staged, user, revision, attempt))
    }

    /// A wrong second-factor code: the challenge stays open for a few more attempts, and the
    /// failure counts on the account's key like a wrong password, so the policy's lock is
    /// reached across challenges.
    #[allow(clippy::too_many_arguments)]
    async fn second_factor_failed(
        &self,
        ctx: &RequestCtx,
        challenge_id: &str,
        pending: Pending,
        user: &UserRecord,
        revision: Revision,
        attempt: &Attempt,
        action: AuditAction,
    ) -> AuthError {
        if let Pending::SecondFactor {
            user: id,
            first,
            attempts,
            generation,
        } = pending
            && attempts + 1 < MAX_CODE_ATTEMPTS
        {
            self.ceremonies.put_back(
                challenge_id.to_owned(),
                Pending::SecondFactor {
                    user: id,
                    first,
                    attempts: attempts + 1,
                    generation,
                },
                ctx.now,
            );
        }
        self.login_failed(ctx, attempt, Some((user, revision)), action)
            .await
    }

    /// `POST /auth/login/totp` (IAM-06).
    ///
    /// # Errors
    ///
    /// [`AuthError::ChallengeInvalid`], [`AuthError::Throttled`],
    /// [`AuthError::InvalidCredentials`] for a wrong or replayed code.
    pub async fn login_totp(
        &self,
        ctx: &RequestCtx,
        user_agent: Option<&str>,
        request: &CodeLogin,
    ) -> Result<LoginOutcome, AuthError> {
        self.login_totp_from(ctx, user_agent, &DeviceMarks::default(), request)
            .await
    }

    /// [`AuthService::login_totp`] from a browser that carries `marks`
    /// ([`AuthService::login_password_from`]).
    ///
    /// # Errors
    ///
    /// As [`AuthService::login_totp`].
    pub async fn login_totp_from(
        &self,
        ctx: &RequestCtx,
        user_agent: Option<&str>,
        marks: &DeviceMarks,
        request: &CodeLogin,
    ) -> Result<LoginOutcome, AuthError> {
        let (pending, staged, user, revision, attempt) = self
            .second_factor(ctx, &request.challenge_id, marks)
            .await?;
        let Some(factor) = user.totp.clone() else {
            return Err(AuthError::TotpNotEnrolled);
        };
        let seed = self
            .vault
            .get_system(&RequestCtx::system(SystemComponent::Auth), factor.secret)
            .await
            .map_err(|error| AuthError::internal(format!("vault: {error}")))?;
        let now_secs = u64::try_from(ctx.now.0.unix_timestamp()).unwrap_or(0);
        let Some(step) = totp::verify(
            seed.expose(),
            &TotpParams::default(),
            request.code.expose(),
            now_secs,
            factor.last_used_step,
        ) else {
            return Err(self
                .second_factor_failed(
                    ctx,
                    &request.challenge_id,
                    pending,
                    &user,
                    revision,
                    &attempt,
                    actions::LOGIN_TOTP,
                )
                .await);
        };
        let mut updated = user.clone();
        if let Some(totp) = updated.totp.as_mut() {
            totp.last_used_step = Some(step);
        }
        let outcome = self
            .finish_second_factor(
                ctx,
                (user_agent, marks),
                updated,
                revision,
                &staged,
                actions::LOGIN_TOTP,
                None,
            )
            .await?;
        self.attempt_succeeded(&attempt, ctx.now);
        Ok(outcome)
    }

    /// `POST /auth/login/recovery` (IAM-06): spends one recovery code.
    ///
    /// # Errors
    ///
    /// As [`AuthService::login_totp`].
    pub async fn login_recovery(
        &self,
        ctx: &RequestCtx,
        user_agent: Option<&str>,
        request: &CodeLogin,
    ) -> Result<LoginOutcome, AuthError> {
        self.login_recovery_from(ctx, user_agent, &DeviceMarks::default(), request)
            .await
    }

    /// [`AuthService::login_recovery`] from a browser that carries `marks`
    /// ([`AuthService::login_password_from`]).
    ///
    /// # Errors
    ///
    /// As [`AuthService::login_totp`].
    pub async fn login_recovery_from(
        &self,
        ctx: &RequestCtx,
        user_agent: Option<&str>,
        marks: &DeviceMarks,
        request: &CodeLogin,
    ) -> Result<LoginOutcome, AuthError> {
        let (pending, staged, user, revision, attempt) = self
            .second_factor(ctx, &request.challenge_id, marks)
            .await?;
        let Some(index) = recovery::find(request.code.expose(), &user.recovery_codes) else {
            return Err(self
                .second_factor_failed(
                    ctx,
                    &request.challenge_id,
                    pending,
                    &user,
                    revision,
                    &attempt,
                    actions::LOGIN_RECOVERY,
                )
                .await);
        };
        let mut updated = user.clone();
        if let Some(code) = updated.recovery_codes.get_mut(index) {
            code.used_at = Some(ctx.now);
        }
        let left = updated.recovery_codes_left();
        let outcome = self
            .finish_second_factor(
                ctx,
                (user_agent, marks),
                updated,
                revision,
                &staged,
                actions::LOGIN_RECOVERY,
                Some(("recovery_codes_left", left.to_string())),
            )
            .await?;
        self.attempt_succeeded(&attempt, ctx.now);
        Ok(outcome)
    }

    /// The batch that completes a second-factor login: the user record, the used challenge
    /// and the session, committed together.
    #[allow(clippy::too_many_arguments)]
    #[allow(
        clippy::disallowed_methods,
        reason = "it writes a sign-in's marked batch"
    )]
    async fn finish_second_factor(
        &self,
        ctx: &RequestCtx,
        (user_agent, marks): (Option<&str>, &DeviceMarks),
        user: UserRecord,
        revision: Revision,
        staged: &StagedUse,
        action: AuditAction,
        context: Option<(&str, String)>,
    ) -> Result<LoginOutcome, AuthError> {
        let mut batch = WriteBatch::completed_sign_in(user.id, ctx.now);
        batch.request = Some(ctx.request);
        staged.stage(&mut batch)?;
        // The used TOTP step or recovery code: a concurrent second login with the same code
        // conflicts here.
        batch.expect_typed(&USERS, &user.id, Some(revision));
        batch.put_typed(&USERS, &user.id, &user)?;
        let (secret, record) = self.stage_session(
            &mut batch,
            &self.settings(),
            &user,
            AuthStrength::PasswordTotp,
            ctx.now,
            ctx.source_ip,
            user_agent,
            false,
        )?;
        let mut draft = Self::audit(
            action,
            vec![ObjectRef::from(user.id), ObjectRef::from(record.id)],
            ctx,
        );
        if let Some((key, value)) = context {
            draft = draft.with_context(key, value);
        }
        batch.audit(draft);
        Ok(LoginOutcome::Session(
            self.complete_login(batch, &user, secret, record, Some(marks))
                .await?,
        ))
    }

    /// `POST /auth/webauthn/login/start`: a discoverable login, a login for a named
    /// account, or the passkey step of a password login.
    ///
    /// # Errors
    ///
    /// [`AuthError::Unavailable`] before a host name exists, [`AuthError::ChallengeInvalid`]
    /// for an unknown password challenge.
    #[allow(
        clippy::disallowed_methods,
        reason = "it writes a sign-in's marked batch"
    )]
    pub async fn webauthn_login_start(
        &self,
        ctx: &RequestCtx,
        request: &WebAuthnLoginStart,
    ) -> Result<WebAuthnLoginOptions, AuthError> {
        let rp = self.relying_party()?;
        let view = self.view().await?;
        let (user, continuation) = if let Some(challenge_id) = &request.challenge_id {
            let (pending, staged) =
                self.ceremonies
                    .take_staged(challenge_id, ctx.now, view.as_ref())?;
            let Pending::SecondFactor {
                user, generation, ..
            } = pending
            else {
                return Err(AuthError::ChallengeInvalid);
            };
            // The second-factor challenge is spent here, in the store, so it cannot also
            // finish a code login or start another passkey step on any controller.
            let mut batch = WriteBatch::completed_sign_in(user, ctx.now);
            batch.request = Some(ctx.request);
            staged.stage(&mut batch)?;
            self.commit(batch).await.map_err(|error| match error {
                AuthError::Conflict => AuthError::ChallengeInvalid,
                other => other,
            })?;
            (Some(user), Some(generation))
        } else if let Some(name) = &request.user_name {
            // A named start answers for the account it names: an existing account with
            // passkeys gets their ids and transports in `allowCredentials`, and the
            // break-glass account the security-key hint, while an unknown or disabled name
            // gets the empty list of a discoverable login. So the answer tells whether the
            // name has passkeys; the discoverable login (no name) tells nothing.
            let found = Self::find_user(view.as_ref(), name)?.filter(|user| !user.disabled);
            (found.map(|user| user.id), None)
        } else {
            (None, None)
        };
        let mut allow = Vec::new();
        let mut hardware = false;
        if let Some(id) = user {
            let (record, _) = Self::load_user(view.as_ref(), id)?;
            hardware = record.break_glass;
            allow = Self::user_credentials(view.as_ref(), id)?
                .into_iter()
                .filter(|credential| !hardware || credential.hardware_key)
                .map(|credential| {
                    CredentialDescriptor::new(&credential.credential_id, credential.transports)
                })
                .collect();
        }
        let challenge = random::array::<32>()?;
        let policy = AssertionPolicy {
            user_verification: if continuation.is_some() {
                UserVerification::Preferred
            } else {
                UserVerification::Required
            },
            hardware_key_required: hardware,
        };
        let discoverable = allow.is_empty();
        let public_key = rp.request_options(&challenge, allow, &policy);
        let ceremony_id = self.ceremonies.open(
            Pending::WebAuthnLogin {
                challenge,
                user,
                discoverable,
                continuation,
            },
            ctx.now,
            self.store.status().revision,
        )?;
        Ok(WebAuthnLoginOptions {
            ceremony_id,
            public_key,
        })
    }

    /// `POST /auth/webauthn/login/finish` (IAM-06, IAM-09).
    ///
    /// # Errors
    ///
    /// [`AuthError::ChallengeInvalid`], [`AuthError::InvalidCredentials`] for an unknown
    /// credential or a failed signature, [`AuthError::BreakGlassHardwareKeyOnly`],
    /// [`AuthError::Throttled`] for the break-glass rate limit, or the [`WebAuthnError`] of
    /// a malformed response.
    pub async fn webauthn_login_finish(
        &self,
        ctx: &RequestCtx,
        user_agent: Option<&str>,
        request: &WebAuthnLoginFinish,
    ) -> Result<NewSession, AuthError> {
        self.webauthn_login_finish_from(ctx, user_agent, &DeviceMarks::default(), request)
            .await
    }

    /// [`AuthService::webauthn_login_finish`] from a browser that carries `marks`: the
    /// completed sign-in renews the device's mark of the account.
    ///
    /// # Errors
    ///
    /// As [`AuthService::webauthn_login_finish`].
    #[allow(
        clippy::disallowed_methods,
        reason = "it writes a sign-in's marked batch"
    )]
    pub async fn webauthn_login_finish_from(
        &self,
        ctx: &RequestCtx,
        user_agent: Option<&str>,
        marks: &DeviceMarks,
        request: &WebAuthnLoginFinish,
    ) -> Result<NewSession, AuthError> {
        let view = self.view().await?;
        let (pending, staged) =
            self.ceremonies
                .take_staged(&request.ceremony_id, ctx.now, view.as_ref())?;
        let Pending::WebAuthnLogin {
            challenge,
            user: expected,
            discoverable,
            continuation,
        } = pending
        else {
            return Err(AuthError::ChallengeInvalid);
        };
        let credential_id = assertion_credential_id(&request.credential)?;
        let Some((owner, _)) = view.get_typed(&CREDENTIAL_IDS, &credential_id)? else {
            return Err(self.webauthn_failed(ctx, None).await);
        };
        if expected.is_some_and(|expected| expected != owner) {
            return Err(self.webauthn_failed(ctx, None).await);
        }
        let (user, revision) = Self::load_user(view.as_ref(), owner)?;
        if user.disabled {
            return Err(self.webauthn_failed(ctx, Some((&user, revision))).await);
        }
        // A passkey cannot be guessed, so it signs in through the account's lock, except
        // where the policy says the lock holds for it too (Hardened). The break-glass
        // account has its own rate limit.
        let attempt = self.attempt(&user.name, Some(&user), ctx, &self.settings());
        if user.break_glass {
            self.throttle
                .check(&break_glass_key(user.id), &break_glass_policy(), ctx.now)
                .map_err(throttled)?;
        } else {
            self.check_passkey(view.as_ref(), &attempt, ctx.now)?;
        }
        let Some((credential, credential_revision)) =
            view.get_typed(&CREDENTIALS, &(owner, credential_id.clone()))?
        else {
            return Err(self.webauthn_failed(ctx, Some((&user, revision))).await);
        };
        if user.break_glass && !credential.hardware_key {
            self.webauthn_failed(ctx, Some((&user, revision))).await;
            return Err(AuthError::BreakGlassHardwareKeyOnly);
        }
        let verified = self
            .verify_login(
                ctx,
                &request.credential,
                &challenge,
                &credential,
                (&user, revision),
                discoverable,
                continuation,
            )
            .await?;
        if user.break_glass {
            self.throttle.record_success(&break_glass_key(user.id));
        }
        let strength = assertion_strength(verified.user_verified, credential.hardware_key);

        let mut updated_credential = credential.clone();
        updated_credential.sign_count = verified.sign_count;
        updated_credential.backup_state = verified.backup_state;
        updated_credential.last_used_at = Some(ctx.now);
        let mut batch = WriteBatch::completed_sign_in(user.id, ctx.now);
        batch.request = Some(ctx.request);
        staged.stage(&mut batch)?;
        batch.expect_typed(
            &CREDENTIALS,
            &(owner, credential_id.clone()),
            Some(credential_revision),
        );
        batch.put_typed(&CREDENTIALS, &(owner, credential_id), &updated_credential)?;
        let (secret, record) = self.stage_session(
            &mut batch,
            &self.settings(),
            &user,
            strength,
            ctx.now,
            ctx.source_ip,
            user_agent,
            user.break_glass,
        )?;
        let action = if user.break_glass {
            Self::stage_alarm(&mut batch, ctx, AlarmKind::BreakGlassLogin, Some(user.id))?;
            actions::LOGIN_BREAK_GLASS
        } else {
            actions::LOGIN_WEBAUTHN
        };
        batch.audit(
            Self::audit(
                action,
                vec![ObjectRef::from(user.id), ObjectRef::from(record.id)],
                ctx,
            )
            .with_context("credential", updated_credential.label.clone())
            .with_context("strength", strength.as_str()),
        );
        let session = self.complete_login(batch, &user, secret, record, Some(marks));
        let session = session.await?;
        // The passkey completed a login from this network: its failures there clear.
        self.attempt_succeeded(&attempt, ctx.now);
        Ok(session)
    }

    /// Verifies the assertion of a WebAuthn login against the stored credential and the
    /// account's user handle. Failures are audited (and alarmed for break-glass). A login
    /// that continues a password login (`continuation`: the account's generation when the
    /// password was verified) holds only for the access that password belonged to.
    #[allow(clippy::too_many_arguments)]
    async fn verify_login(
        &self,
        ctx: &RequestCtx,
        response: &crate::webauthn::AuthenticationResponse,
        challenge: &[u8],
        credential: &crate::model::CredentialRecord,
        (user, revision): (&UserRecord, Revision),
        discoverable: bool,
        continuation: Option<u64>,
    ) -> Result<crate::webauthn::VerifiedAssertion, AuthError> {
        if continuation.is_some_and(|generation| !user.admits(Issued::Session(generation))) {
            return Err(AuthError::ChallengeInvalid);
        }
        let rp = self.relying_party()?;
        let policy = AssertionPolicy {
            user_verification: if continuation.is_some() && !user.break_glass {
                UserVerification::Preferred
            } else {
                UserVerification::Required
            },
            hardware_key_required: user.break_glass,
        };
        let verified = match rp.finish_assertion(
            response,
            challenge,
            &StoredKey {
                credential_id: &credential.credential_id,
                public_key: &credential.public_key,
                sign_count: credential.sign_count,
                backup_eligible: credential.backup_eligible,
            },
            &policy,
        ) {
            Ok(verified) => verified,
            Err(error) => {
                let failure = self.webauthn_failed(ctx, Some((user, revision))).await;
                return Err(match error {
                    WebAuthnError::SignatureInvalid
                    | WebAuthnError::CounterRegression
                    | WebAuthnError::CredentialMismatch => failure,
                    WebAuthnError::BackupEligibleRefused => AuthError::BreakGlassHardwareKeyOnly,
                    other => AuthError::WebAuthn(other),
                });
            }
        };
        let handle = user.user_handle();
        match &verified.user_handle {
            Some(returned) if returned.as_slice() != handle.as_slice() => {
                return Err(self.webauthn_failed(ctx, Some((user, revision))).await);
            }
            None if discoverable => {
                return Err(self.webauthn_failed(ctx, Some((user, revision))).await);
            }
            _ => {}
        }
        Ok(verified)
    }

    /// A failed WebAuthn login: audited, and for the break-glass account rate limited and
    /// alarmed.
    #[allow(
        clippy::disallowed_methods,
        reason = "it writes a sign-in's marked batch"
    )]
    async fn webauthn_failed(
        &self,
        ctx: &RequestCtx,
        user: Option<(&UserRecord, Revision)>,
    ) -> AuthError {
        let mut batch = WriteBatch::failed_sign_in(
            Principal::system(SystemComponent::Auth),
            user.map(|(user, _)| user.id),
            ctx.now,
        );
        batch.request = Some(ctx.request);
        let objects = user
            .map(|(user, _)| vec![ObjectRef::from(user.id)])
            .unwrap_or_default();
        let break_glass = user.is_some_and(|(user, _)| user.break_glass);
        let action = if break_glass {
            actions::LOGIN_BREAK_GLASS
        } else {
            actions::LOGIN_WEBAUTHN
        };
        batch.audit(
            AuditDraft::failed(action, objects, &AuthError::InvalidCredentials)
                .with_source_ip(ctx.source_ip),
        );
        if let Some((user, _)) = user.filter(|(user, _)| user.break_glass) {
            self.throttle
                .record_failure(&break_glass_key(user.id), &break_glass_policy(), ctx.now);
            if let Err(error) =
                Self::stage_alarm(&mut batch, ctx, AlarmKind::BreakGlassFailure, Some(user.id))
            {
                tracing::error!(%error, "could not stage an alarm");
            }
        }
        let tried = user.map_or(("", None), |(user, _)| (user.name.as_str(), Some(user.id)));
        self.record_failure(batch, tried)
            .await
            .map_or(AuthError::InvalidCredentials, AuthError::from)
    }

    /// `POST /auth/logout`: ends the session of the request.
    ///
    /// # Errors
    ///
    /// [`AuthError::Unauthenticated`] without a session, or a store error.
    pub async fn logout(&self, ctx: &RequestCtx) -> Result<(), AuthError> {
        let (user, session, _) = Self::session_principal(ctx)?;
        let view = self.view().await?;
        if let Some(found) = Self::load_session(view.as_ref(), user, session)? {
            let mut batch = WriteBatch::for_request(ctx);
            Self::stage_revoke(&mut batch, std::slice::from_ref(&found));
            batch.audit(Self::audit(
                actions::LOGOUT,
                vec![ObjectRef::from(user), ObjectRef::from(session)],
                ctx,
            ));
            self.commit(batch).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn break_glass_is_rate_limited_but_never_locked() {
        let policy = break_glass_policy();
        assert_eq!(policy.mode, LockoutMode::ProgressiveDelay);
        assert!(policy.delay_after(10) <= Duration::from_secs(600));
        assert_ne!(
            break_glass_key(UserId::generate()),
            ThrottleKey::account("break-glass")
        );
    }

    #[test]
    fn hardened_hashes_harder() {
        assert_eq!(
            hash_strength(&Profile::Hardened.defaults()),
            HashStrength::Hardened
        );
        assert_eq!(
            hash_strength(&Profile::Home.defaults()),
            HashStrength::Baseline
        );
    }
}
