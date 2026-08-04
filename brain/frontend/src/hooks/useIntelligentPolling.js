import { useState, useEffect, useCallback, useRef } from 'react';

/**
 * Hook de polling simplifié.
 * Ne change de fréquence que si on lui demande explicitement.
 */
export function useIntelligentPolling(fetchFn, options = {}) {
    const {
        fastInterval = 3000,
        slowInterval = 30000,
        fastDuration = 120000,
    } = options;

    const [interval, setIntervalTime] = useState(slowInterval);
    const timerRef = useRef(null);

    const fetch = useCallback(async () => {
        if (document.hidden) return;
        try {
            await fetchFn();
        } catch (error) {
            console.error('Polling error:', error);
        }
    }, [fetchFn]);

    useEffect(() => {
        const i = setInterval(fetch, interval);
        return () => clearInterval(i);
    }, [fetch, interval]);

    const startFastPolling = useCallback(() => {
        setIntervalTime(fastInterval);

        // Annuler le timer précédent si existant
        if (timerRef.current) clearTimeout(timerRef.current);

        // Programmer le retour au mode lent
        timerRef.current = setTimeout(() => {
            setIntervalTime(slowInterval);
            timerRef.current = null;
        }, fastDuration);
    }, [fastInterval, slowInterval, fastDuration]);

    return {
        startFastPolling,
        isFast: interval === fastInterval,
        refetch: fetch
    };
}
