use super::*;
use crate::grants::Refusal;

impl Registry {
    pub(crate) fn register(
        &mut self,
        registration: Registration,
    ) -> Result<Vec<RegistrationId>, Refusal> {
        let mut displaced = Vec::new();
        let checked = self
            .snapshot_register(&registration, self.watermark)?
            .map(|target| target.check(&registration.root));
        if let Some((row, prior)) = self.prepare_register(registration, self.watermark, checked)? {
            displaced.extend(prior.and_then(|id| self.remove(id)).map(|row| row.id));
            self.insert(row);
        }
        Ok(displaced)
    }

    pub(crate) fn unregister(
        &mut self,
        session: &str,
        caller: &PeerIdentity,
    ) -> Result<Vec<RegistrationId>, Refusal> {
        let checked = self
            .snapshot_unregister(session, self.watermark)?
            .map(|target| target.check(caller));
        Ok(self
            .removable(session, caller, self.watermark, checked)?
            .and_then(|id| self.remove(id))
            .map(|row| row.id)
            .into_iter()
            .collect())
    }
}
