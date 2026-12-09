import { beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
    customFetch: vi.fn(),
    addSuccessToast: vi.fn(),
    addErrorToast: vi.fn(),
}));

vi.mock('panel/api/customFetch', () => ({
    customFetch: mocks.customFetch,
}));

vi.mock('panel/stores/toasts', () => ({
    addSuccessToast: mocks.addSuccessToast,
    addErrorToast: mocks.addErrorToast,
}));

vi.mock('panel/common/intl', () => ({
    default: {
        getMessage: (key: string) => key,
    },
}));

import {
    alertsState,
    buildAlertsPayload,
    parseWebhookText,
    saveAlertsConfig,
    setAlertsState,
} from 'panel/stores/alerts';

describe('alerts store', () => {
    beforeEach(() => {
        vi.clearAllMocks();
        setAlertsState({
            enabled: true,
            webhookText: 'https://example.com/hook-1\n\nhttps://example.com/hook-2\n',
            filter_update: { enabled: true },
            upstream_health: { enabled: true, failure_threshold: 4 },
            disk: { enabled: true, min_free_space: '2GB' },
        });
    });

    it('parses one webhook URL per non-empty line', () => {
        expect(parseWebhookText('  https://a.test/hook \n\n https://b.test/hook \n')).toEqual([
            'https://a.test/hook',
            'https://b.test/hook',
        ]);
    });

    it('builds the API payload from the form state', () => {
        expect(buildAlertsPayload(alertsState)).toEqual({
            enabled: true,
            webhook_urls: ['https://example.com/hook-1', 'https://example.com/hook-2'],
            filter_update: { enabled: true },
            upstream_health: {
                enabled: true,
                check_interval_seconds: 60,
                failure_threshold: 4,
                timeout_seconds: 5,
            },
            disk: {
                enabled: true,
                path: '',
                min_free_space: '2GB',
                check_interval_seconds: 60,
            },
        });
    });

    it('saves the payload and updates the store from the response', async () => {
        mocks.customFetch.mockResolvedValue({
            enabled: true,
            webhook_urls: ['https://saved.example/hook'],
        });

        const result = await saveAlertsConfig();

        expect(result).toBe(true);
        expect(mocks.customFetch).toHaveBeenCalledWith(
            'control/alerts/config/update',
            expect.objectContaining({
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
            }),
        );

        const requestInit = mocks.customFetch.mock.calls[0][1] as RequestInit;
        expect(JSON.parse(requestInit.body as string)).toEqual(
            expect.objectContaining({
                enabled: true,
                webhook_urls: ['https://example.com/hook-1', 'https://example.com/hook-2'],
            }),
        );
        expect(alertsState.webhookText).toBe('https://saved.example/hook');
        expect(alertsState.processing).toBe(false);
        expect(mocks.addSuccessToast).toHaveBeenCalledWith('changes_saved_success');
    });

    it('reports a failed save through the toast store', async () => {
        mocks.customFetch.mockRejectedValue(new Error('network down'));

        const result = await saveAlertsConfig();

        expect(result).toBe(false);
        expect(mocks.addErrorToast).toHaveBeenCalledWith({ error: expect.any(Error) });
        expect(alertsState.processing).toBe(false);
    });
});
