import { useEffect } from 'react';
import { useLocation } from 'react-router-dom';

// Search results and notifications navigate with `state: { emailId }`. A page
// that only read that state when it first mounted ignored a second click while
// it was already open. `location.key` changes on every navigation, so this
// fires again even if the same email is chosen twice.
export function useRouteEmailId(onEmailId: (emailId: string) => void): void {
  const location = useLocation();
  const routeEmailId = (location.state as { emailId?: string } | null)?.emailId ?? null;

  useEffect(() => {
    if (routeEmailId) onEmailId(routeEmailId);
    // onEmailId is a state setter; re-running on identity changes is not wanted.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [routeEmailId, location.key]);
}
