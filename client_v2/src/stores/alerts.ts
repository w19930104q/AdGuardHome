import { createStore } from 'solid-js/store';

import { customFetch } from 'panel/api/customFetch';
import intl from 'panel/common/intl';
import { addErrorToast, addSuccessToast } from 'panel/stores/toasts';

export type AlertToggleConfig = {
    enabled?: boolean;
};

export type AlertUpstreamHealthConfig = {
    enabled?: boolean;
    check_interval_seconds?: number;
    failure_threshold?: number;
    timeout_seconds?: number;
};

export type AlertDiskConfig = {
    enabled?: boolean;
    path?: string;
    min_free_space?: string;
    min_free_space_bytes?: number;
    check_interval_seconds?: number;
};

export type AlertConfig = {
    enabled?: boolean;
    webhook_urls?: string[];
    timeout_seconds?: number;
    rate_limit_interval_seconds?: number;
    max_attempts?: number;
    retry_initial_interval_seconds?: number;
    retry_max_interval_seconds?: number;
    filter_update?: AlertToggleConfig;
    upstream_health?: AlertUpstreamHealthConfig;
    disk?: AlertDiskConfig;
};

type AlertsState = AlertConfig & {
    initialized: boolean;
    processing: boolean;
    webhookText: string;
};

const initialState: AlertsState = {
    enabled: false,
    webhook_urls: [],
    timeout_seconds: 10,
    rate_limit_interval_seconds: 300,
    max_attempts: 5,
    retry_initial_interval_seconds: 1,
    retry_max_interval_seconds: 300,
    filter_update: { enabled: true },
    upstream_health: {
        enabled: true,
        check_interval_seconds: 60,
        failure_threshold: 3,
        timeout_seconds: 5,
    },
    disk: {
        enabled: true,
        path: '',
        min_free_space: '1GB',
        check_interval_seconds: 60,
    },
    initialized: false,
    processing: false,
    webhookText: '',
};

const [alertsState, setAlertsState] = createStore<AlertsState>(initialState);

export { alertsState, setAlertsState };

export const parseWebhookText = (value: string): string[] =>
    value
        .split(/\r?\n/)
        .map((url) => url.trim())
        .filter((url) => url.length > 0);

export const buildAlertsPayload = (state: AlertsState): AlertConfig => ({
    enabled: state.enabled ?? false,
    webhook_urls: parseWebhookText(state.webhookText),
    filter_update: {
        enabled: state.filter_update?.enabled ?? true,
    },
    upstream_health: {
        enabled: state.upstream_health?.enabled ?? true,
        check_interval_seconds: state.upstream_health?.check_interval_seconds ?? 60,
        failure_threshold: state.upstream_health?.failure_threshold ?? 3,
        timeout_seconds: state.upstream_health?.timeout_seconds ?? 5,
    },
    disk: {
        enabled: state.disk?.enabled ?? true,
        path: state.disk?.path ?? '',
        min_free_space: state.disk?.min_free_space || '1GB',
        check_interval_seconds: state.disk?.check_interval_seconds ?? 60,
    },
});

export const getAlertsConfig = async (): Promise<void> => {
    try {
        const config = await customFetch<AlertConfig>('control/alerts/config');
        setAlertsState({
            ...config,
            initialized: true,
            webhookText: (config.webhook_urls ?? []).join('\n'),
        });
    } catch (error) {
        addErrorToast({ error });
        setAlertsState('initialized', true);
    }
};

export const saveAlertsConfig = async (): Promise<boolean> => {
    setAlertsState('processing', true);

    try {
        const saved = await customFetch<AlertConfig>('control/alerts/config/update', {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(buildAlertsPayload(alertsState)),
        });

        setAlertsState({
            ...saved,
            initialized: true,
            webhookText: (saved.webhook_urls ?? []).join('\n'),
        });
        addSuccessToast(intl.getMessage('changes_saved_success'));

        return true;
    } catch (error) {
        addErrorToast({ error });
        return false;
    } finally {
        setAlertsState('processing', false);
    }
};
