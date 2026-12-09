import { fireEvent, render, screen, waitFor } from '@solidjs/testing-library';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
    customFetch: vi.fn(),
}));

vi.mock('panel/api/customFetch', () => ({
    customFetch: mocks.customFetch,
}));

vi.mock('panel/common/intl', () => ({
    default: {
        getMessage: (key: string) => key,
    },
}));

import { AlertSettings } from 'panel/components/Settings/AlertSettings';

describe('AlertSettings', () => {
    beforeEach(() => {
        vi.clearAllMocks();
        mocks.customFetch.mockImplementation(async (url: string, options?: RequestInit) => {
            if (!options) {
                return {
                    enabled: true,
                    webhook_urls: ['https://example.com/hook'],
                    filter_update: { enabled: true },
                    upstream_health: { enabled: true, failure_threshold: 3 },
                    disk: { enabled: true, min_free_space: '1GB' },
                };
            }

            return {
                enabled: true,
                webhook_urls: ['https://saved.example/hook'],
            };
        });
    });

    it('loads the configuration, edits webhook URLs, and saves', async () => {
        render(() => <AlertSettings />);

        const textarea = await screen.findByTestId('alerts-webhook-textarea');
        expect(textarea).toHaveValue('https://example.com/hook');

        fireEvent.change(textarea, {
            target: { value: 'https://new.example/hook\nhttps://second.example/hook' },
        });
        fireEvent.click(screen.getByTestId('alerts-save-button'));

        await waitFor(() => {
            expect(mocks.customFetch).toHaveBeenCalledWith(
                'control/alerts/config/update',
                expect.objectContaining({ method: 'PUT' }),
            );
        });

        const requestInit = mocks.customFetch.mock.calls.at(-1)[1] as RequestInit;
        expect(JSON.parse(requestInit.body as string)).toEqual(
            expect.objectContaining({
                enabled: true,
                webhook_urls: ['https://new.example/hook', 'https://second.example/hook'],
            }),
        );
    });

    it('hides the form when alerting is disabled', async () => {
        mocks.customFetch.mockResolvedValue({
            enabled: false,
            webhook_urls: [],
        });

        render(() => <AlertSettings />);

        await waitFor(() => {
            const enabled = document.querySelector<HTMLInputElement>('#alerts_enabled');
            expect(enabled).not.toBeNull();
            expect(enabled?.checked).toBe(false);
        });
        expect(screen.queryByTestId('alerts-webhook-textarea')).not.toBeInTheDocument();
    });
});
