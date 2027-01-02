use super::{RegistrationKind, RegistrationRow};
use crate::grants::{Refusal, Registration, RegistrationId, Registry};
use crate::peer::{Liveness, PeerIdentity};

pub(crate) struct ClaimTarget {
    id: RegistrationId,
    root: PeerIdentity,
}

pub(crate) struct CheckedClaim {
    id: RegistrationId,
    authority: ClaimAuthority,
}

enum ClaimAuthority {
    Reaped,
    Descendant,
    Foreign { holder_pid: Option<i32> },
}

impl ClaimTarget {
    fn from_row(row: &RegistrationRow) -> Self {
        Self {
            id: row.id,
            root: row.registration.root.clone(),
        }
    }

    pub(crate) fn check(self, caller: &PeerIdentity) -> CheckedClaim {
        // Only affirmative reap releases an old name to an unrelated caller.
        let authority = if self.root.liveness() == Liveness::Exited {
            ClaimAuthority::Reaped
        } else if caller.descends_from(&self.root) {
            ClaimAuthority::Descendant
        } else {
            ClaimAuthority::Foreign {
                holder_pid: self.root.pid(),
            }
        };
        #[cfg(test)]
        tests::checked();
        CheckedClaim {
            id: self.id,
            authority,
        }
    }
}

fn authorize_claim(
    row: Option<&RegistrationRow>,
    caller: &PeerIdentity,
    checked: Option<CheckedClaim>,
) -> Result<Option<RegistrationId>, Refusal> {
    let Some(row) = row else { return Ok(None) };
    let checked = checked
        .filter(|checked| checked.id == row.id)
        .ok_or(Refusal::NewerRegistration)?;
    match checked.authority {
        ClaimAuthority::Reaped => Ok(Some(row.id)),
        ClaimAuthority::Descendant if caller.is_running() && row.registration.root.is_running() => {
            Ok(Some(row.id))
        }
        ClaimAuthority::Descendant => Err(Refusal::ForeignClaim { holder_pid: None }),
        ClaimAuthority::Foreign { holder_pid } => Err(Refusal::ForeignClaim { holder_pid }),
    }
}

enum RegisterTarget<'a> {
    Idempotent,
    Claim(Option<&'a RegistrationRow>),
}

impl Registry {
    fn register_target(
        &self,
        registration: &Registration,
        stamp: RegistrationId,
    ) -> Result<RegisterTarget<'_>, Refusal> {
        let by_token = self.registration(&registration.token);
        let by_name = self.named(&registration.session);
        if by_token
            .into_iter()
            .chain(by_name)
            .any(RegistrationRow::leased)
        {
            return Err(Refusal::LeasedRegistration);
        }
        if by_token
            .into_iter()
            .chain(by_name)
            .any(|row| row.id > stamp)
        {
            return Err(Refusal::NewerRegistration);
        }
        if let Some(row) = by_token {
            return if row.registration.session == registration.session {
                Ok(RegisterTarget::Idempotent)
            } else {
                Err(Refusal::TokenBoundElsewhere)
            };
        }
        Ok(RegisterTarget::Claim(by_name))
    }

    pub(crate) fn snapshot_register(
        &self,
        registration: &Registration,
        stamp: RegistrationId,
    ) -> Result<Option<ClaimTarget>, Refusal> {
        match self.register_target(registration, stamp)? {
            RegisterTarget::Idempotent => Ok(None),
            RegisterTarget::Claim(row) => Ok(row.map(ClaimTarget::from_row)),
        }
    }

    pub(crate) fn prepare_register(
        &self,
        registration: Registration,
        stamp: RegistrationId,
        checked: Option<CheckedClaim>,
    ) -> Result<Option<(RegistrationRow, Option<RegistrationId>)>, Refusal> {
        let RegisterTarget::Claim(row) = self.register_target(&registration, stamp)? else {
            return Ok(None);
        };
        let displaced = authorize_claim(row, &registration.root, checked)?;
        if displaced.is_none()
            && self
                .sessions
                .values()
                .filter(|row| matches!(row.kind, RegistrationKind::Legacy))
                .count()
                >= self.legacy_limit
        {
            return Err(Refusal::LegacyCapacity);
        }
        Ok(Some((
            self.next_row(registration, RegistrationKind::Legacy)?,
            displaced,
        )))
    }

    fn unregister_target(
        &self,
        session: &str,
        stamp: RegistrationId,
    ) -> Result<Option<&RegistrationRow>, Refusal> {
        let row = self.named(session);
        if row.is_some_and(RegistrationRow::leased) {
            return Err(Refusal::LeasedRegistration);
        }
        if row.is_some_and(|row| row.id > stamp) {
            return Err(Refusal::NewerRegistration);
        }
        Ok(row)
    }

    pub(crate) fn snapshot_unregister(
        &self,
        session: &str,
        stamp: RegistrationId,
    ) -> Result<Option<ClaimTarget>, Refusal> {
        Ok(self
            .unregister_target(session, stamp)?
            .map(ClaimTarget::from_row))
    }

    pub(crate) fn removable(
        &self,
        session: &str,
        caller: &PeerIdentity,
        stamp: RegistrationId,
        checked: Option<CheckedClaim>,
    ) -> Result<Option<RegistrationId>, Refusal> {
        authorize_claim(self.unregister_target(session, stamp)?, caller, checked)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::RefCell;

    type ClaimObserver = Box<dyn FnOnce()>;
    thread_local! {
        static CHECKED: RefCell<Option<ClaimObserver>> = const { RefCell::new(None) };
    }

    pub(crate) fn on_checked(observer: impl FnOnce() + 'static) {
        CHECKED.with(|slot| *slot.borrow_mut() = Some(Box::new(observer)));
    }

    pub(super) fn checked() {
        if let Some(observe) = CHECKED.with(|slot| slot.borrow_mut().take()) {
            observe();
        }
    }
}
