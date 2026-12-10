import { useCallback, useEffect, useState } from 'react';

/** Loads one GET endpoint through the secure client (decryption happens in the interceptor). */
export function useApi(portal, url) {
  const [state, setState] = useState({ data: null, error: null, loading: true });

  const reload = useCallback(async () => {
    setState((s) => ({ ...s, loading: true }));
    try {
      const { data } = await portal.api.get(url);
      setState({ data, error: null, loading: false });
    } catch (err) {
      setState({ data: null, error: describe(err), loading: false });
    }
  }, [portal, url]);

  useEffect(() => {
    reload();
  }, [reload]);

  return { ...state, reload };
}

export function describe(err) {
  const code = err.response?.data?.code;
  if (code) return `${err.response.status} ${code}`;
  if (err.response?.status === 403) return '403 Forbidden: your role cannot see this.';
  return `${err.name}: ${err.message}`;
}

export const money = (amount, currency = 'INR') =>
  new Intl.NumberFormat('en-IN', { style: 'currency', currency }).format(amount);
