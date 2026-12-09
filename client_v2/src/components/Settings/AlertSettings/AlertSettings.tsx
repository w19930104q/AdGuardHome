import { onMount, Show } from 'solid-js';
import cn from 'clsx';

import intl from 'panel/common/intl';
import { Button } from 'panel/common/ui/Button';
import { PageLoader } from 'panel/common/ui/Loader';
import { SettingRow } from 'panel/common/ui/SettingRow';
import { Input } from 'panel/common/controls/Input';
import { Textarea } from 'panel/common/controls/Textarea';
import theme from 'panel/lib/theme';
import { alertsState, getAlertsConfig, saveAlertsConfig, setAlertsState } from 'panel/stores/alerts';

import settingsStyles from '../Settings.module.pcss';
import styles from './AlertSettings.module.pcss';

export const AlertSettings = () => {
    onMount(() => {
        void getAlertsConfig();
    });

    const handleWebhookInput = (event: Event) => {
        const target = event.currentTarget as HTMLTextAreaElement;
        setAlertsState('webhookText', target.value);
    };

    const handleUpstreamThresholdInput = (event: Event) => {
        const target = event.currentTarget as HTMLInputElement;
        setAlertsState('upstream_health', 'failure_threshold', Number(target.value));
    };

    const handleDiskThresholdInput = (event: Event) => {
        const target = event.currentTarget as HTMLInputElement;
        setAlertsState('disk', 'min_free_space', target.value);
    };

    return (
        <div class={settingsStyles.section} id="alerts" data-testid="alert-settings">
            <SettingRow
                variant="switch"
                id="alerts_enabled"
                title={intl.getMessage('alerts_title')}
                description={intl.getMessage('alerts_description')}
                titleClass={cn(
                    theme.title.h5,
                    theme.title.h4_tablet,
                    theme.text.bold,
                    settingsStyles.sectionTitle,
                )}
                checked={!!alertsState.enabled}
                disabled={!alertsState.initialized || alertsState.processing}
                onChange={(enabled) => setAlertsState('enabled', enabled)}
            />

            <Show when={alertsState.initialized} fallback={<PageLoader />}>
                <Show when={alertsState.enabled}>
                    <div class={styles.form}>
                        <div class={styles.field}>
                            <Textarea
                                id="alerts_webhook_urls"
                                label={intl.getMessage('alerts_webhook_urls')}
                                value={alertsState.webhookText}
                                rows={4}
                                placeholder="https://example.com/alerts/hook"
                                disabled={alertsState.processing}
                                data-testid="alerts-webhook-textarea"
                                onChange={handleWebhookInput}
                            />
                            <p class={styles.hint}>{intl.getMessage('alerts_webhook_hint')}</p>
                        </div>

                        <SettingRow
                            variant="switch"
                            id="alerts_filter_update"
                            title={intl.getMessage('alerts_filter_update')}
                            description={intl.getMessage('alerts_filter_update_desc')}
                            checked={!!alertsState.filter_update?.enabled}
                            disabled={alertsState.processing}
                            onChange={(enabled) =>
                                setAlertsState('filter_update', 'enabled', enabled)
                            }
                        />

                        <SettingRow
                            variant="switch"
                            id="alerts_upstream_health"
                            title={intl.getMessage('alerts_upstream_health')}
                            description={intl.getMessage('alerts_upstream_health_desc')}
                            checked={!!alertsState.upstream_health?.enabled}
                            disabled={alertsState.processing}
                            onChange={(enabled) =>
                                setAlertsState('upstream_health', 'enabled', enabled)
                            }
                        />

                        <SettingRow
                            variant="switch"
                            id="alerts_disk_space"
                            title={intl.getMessage('alerts_disk_space')}
                            description={intl.getMessage('alerts_disk_space_desc')}
                            checked={!!alertsState.disk?.enabled}
                            disabled={alertsState.processing}
                            onChange={(enabled) => setAlertsState('disk', 'enabled', enabled)}
                        />

                        <div class={styles.grid}>
                            <Input
                                id="alerts_upstream_threshold"
                                type="number"
                                min={1}
                                max={20}
                                label={intl.getMessage('alerts_upstream_threshold')}
                                value={alertsState.upstream_health?.failure_threshold ?? 3}
                                disabled={
                                    alertsState.processing ||
                                    !alertsState.upstream_health?.enabled
                                }
                                data-testid="alerts-upstream-threshold"
                                onChange={handleUpstreamThresholdInput}
                            />
                            <Input
                                id="alerts_disk_threshold"
                                label={intl.getMessage('alerts_disk_threshold')}
                                value={alertsState.disk?.min_free_space ?? '1GB'}
                                placeholder="1GB"
                                disabled={alertsState.processing || !alertsState.disk?.enabled}
                                data-testid="alerts-disk-threshold"
                                onChange={handleDiskThresholdInput}
                            />
                        </div>

                        <div class={styles.actions}>
                            <Button
                                variant="primary"
                                onClick={() => void saveAlertsConfig()}
                                disabled={alertsState.processing}
                                data-testid="alerts-save-button"
                            >
                                {intl.getMessage('save')}
                            </Button>
                        </div>
                    </div>
                </Show>
            </Show>
        </div>
    );
};
