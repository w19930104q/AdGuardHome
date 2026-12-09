package home

import (
	"context"
	"errors"
	"fmt"

	"github.com/AdguardTeam/AdGuardHome/internal/aghalg"
	"github.com/AdguardTeam/AdGuardHome/internal/aghtls"
	"github.com/AdguardTeam/AdGuardHome/internal/arpdb"
	"github.com/AdguardTeam/AdGuardHome/internal/home/confighistory"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	yaml "go.yaml.in/yaml/v4"
)

// errInvalidConfigHistoryRequest is returned when a rollback request is
// malformed or points to an unusable configuration snapshot.
var errInvalidConfigHistoryRequest = errors.New("invalid configuration history request")

// rollbackConfig restores the complete configuration snapshot identified by
// id, applies it to the running services, and records the restored state as a
// new history entry.
func (web *webAPI) rollbackConfig(
	ctx context.Context,
	id string,
) (entry confighistory.Entry, err error) {
	globalContext.controlLock.Lock()
	defer globalContext.controlLock.Unlock()

	if id == "" {
		return confighistory.Entry{}, fmt.Errorf("%w: snapshot id is empty", errInvalidConfigHistoryRequest)
	}

	data, err := configHistoryStore.Read(ctx, id)
	if err != nil {
		return confighistory.Entry{}, fmt.Errorf("%w: %w", errInvalidConfigHistoryRequest, err)
	}

	restored := &configuration{}
	err = yaml.Unmarshal(data, restored)
	if err != nil {
		return confighistory.Entry{}, fmt.Errorf(
			"%w: decoding config history snapshot: %w",
			errInvalidConfigHistoryRequest,
			err,
		)
	}

	applyConfigHistoryDefaults(&restored.ConfigHistory)

	if restored.DNS.UpstreamTimeout == 0 {
		restored.DNS.UpstreamTimeout = config.DNS.UpstreamTimeout
	}

	if restored.DHCP == nil {
		restored.DHCP = config.DHCP
	}
	if restored.Clients == nil {
		restored.Clients = config.Clients
	}
	if restored.Filtering == nil {
		restored.Filtering = config.Filtering
	}
	if restored.Clients.Sources == nil {
		restored.Clients.Sources = config.Clients.Sources
	}
	if restored.HTTPConfig.DoH == nil {
		restored.HTTPConfig.DoH = config.HTTPConfig.DoH
	}
	if restored.HTTPConfig.Pprof == nil {
		restored.HTTPConfig.Pprof = config.HTTPConfig.Pprof
	}
	if restored.DNS.EDNSClientSubnet == nil {
		restored.DNS.EDNSClientSubnet = config.DNS.EDNSClientSubnet
	}
	if restored.DNS.PendingRequests == nil {
		restored.DNS.PendingRequests = config.DNS.PendingRequests
	}

	validationErr := validateConfig(ctx, web.logger, restored, nil)
	if validationErr != nil {
		return confighistory.Entry{}, fmt.Errorf(
			"%w: validating restored configuration: %w",
			errInvalidConfigHistoryRequest,
			validationErr,
		)
	}

	err = validateConfigPorts(restored)
	if err != nil {
		return confighistory.Entry{}, fmt.Errorf(
			"%w: validating restored configuration: %w",
			errInvalidConfigHistoryRequest,
			err,
		)
	}

	err = validateTLSCipherIDs(restored.TLS.OverrideTLSCiphers)
	if err != nil {
		return confighistory.Entry{}, fmt.Errorf(
			"%w: validating restored tls configuration: %w",
			errInvalidConfigHistoryRequest,
			err,
		)
	}

	err = web.applyRestoredConfig(ctx, restored)
	if err != nil {
		return confighistory.Entry{}, err
	}

	config.Lock()
	replaceConfigPreservingLock(config, restored)
	config.fileData = nil
	config.Unlock()

	if web.auth != nil {
		err = web.auth.replaceUsers(ctx, restored.Users)
		if err != nil {
			return confighistory.Entry{}, fmt.Errorf(
				"%w: applying users configuration: %w",
				errInvalidConfigHistoryRequest,
				err,
			)
		}

		sessionTTL := time.Duration(restored.HTTPConfig.SessionTTL)
		if sessionTTL > 0 {
			web.auth.replaceSessionTTL(sessionTTL)
		}
		if restored.AuthAttempts > 0 && restored.AuthBlockMin > 0 {
			web.auth.rateLimiter.setConfig(
				time.Duration(restored.AuthBlockMin)*time.Minute,
				restored.AuthAttempts,
			)
		}
	}

	err = config.writeWithHistory(
		ctx,
		web.logger,
		web.tlsManager.ExtendedTLSConfig(),
		web.auth,
		web.conf.workDir,
		web.conf.confPath,
		false,
		confighistory.OperationRollback,
	)
	if err != nil {
		return confighistory.Entry{}, err
	}

	entries, err := configHistoryStore.List(ctx)
	if err != nil {
		return confighistory.Entry{}, err
	}

	if len(entries) == 0 {
		return confighistory.Entry{}, fmt.Errorf("rollback history entry is missing")
	}

	return entries[len(entries)-1], nil
}

// applyRestoredConfig updates all runtime services from restored without
// replacing the global [config] until every service accepted the change.
func (web *webAPI) applyRestoredConfig(
	ctx context.Context,
	restored *configuration,
) (err error) {
	if globalContext.stats != nil {
		err = globalContext.stats.ApplyConfig(ctx, &restored.Stats)
		if err != nil {
			return fmt.Errorf("%w: %w", errInvalidConfigHistoryRequest, err)
		}
	}

	if globalContext.queryLog != nil {
		err = globalContext.queryLog.ApplyConfig(ctx, &restored.QueryLog)
		if err != nil {
			return fmt.Errorf("%w: %w", errInvalidConfigHistoryRequest, err)
		}
	}

	if globalContext.filters != nil {
		err = globalContext.filters.ApplyConfig(ctx, restored.Filtering)
		if err != nil {
			return fmt.Errorf("%w: applying filtering configuration: %w", errInvalidConfigHistoryRequest, err)
		}

		globalContext.filters.EnableFilters(false)
	}

	var arpDB arpdb.Interface
	if restored.Clients.Sources.ARP {
		arpDB = arpdb.New(web.baseLogger.With(slogutil.KeyPrefix, "arpdb"))
	}

	if globalContext.dhcpServer != nil && restored.DHCP != nil {
		dhcpConf := dhcpConfigToInternal(
			restored.DHCP,
			web.baseLogger,
			web.confModifier,
			web.httpReg,
			web.conf.workDir,
		)

		err = globalContext.dhcpServer.Reconfigure(ctx, dhcpConf)
		if err != nil {
			return fmt.Errorf("%w: applying dhcp configuration: %w", errInvalidConfigHistoryRequest, err)
		}

		if globalContext.dnsServer != nil {
			globalContext.dnsServer.SetDHCPServer(globalContext.dhcpServer)
		}
	}

	err = globalContext.clients.ApplyConfig(
		ctx,
		restored.Clients,
		globalContext.dhcpServer,
		web.hostsContainer,
		arpDB,
		restored.Filtering,
		nil,
	)
	if err != nil {
		return fmt.Errorf("%w: applying client configuration: %w", errInvalidConfigHistoryRequest, err)
	}

	tlsConf := confFromTLSSettings(&restored.TLS)
	currentTLSConf := web.tlsManager.ExtendedTLSConfig()
	tlsConf.CertificateChainData = currentTLSConf.CertificateChainData
	tlsConf.PrivateKeyData = currentTLSConf.PrivateKeyData
	status := &aghtls.TLSConfigStatus{}
	err = aghtls.LoadTLSConfig(ctx, web.logger, web.tlsManager, tlsConf, status)
	if err != nil {
		return fmt.Errorf("%w: loading restored tls configuration: %w", errInvalidConfigHistoryRequest, err)
	}

	tlsConf.Status = *status
	restartHTTPS, err := web.tlsManager.SetExtendedTLSConfig(
		ctx,
		aghalg.NBTrue,
		tlsConf,
	)
	if err != nil {
		return fmt.Errorf("applying tls configuration: %w", err)
	}
	restored.TLS.ServePlainDNS = tlsConf.ServePlainDNS

	if globalContext.dnsServer != nil {
		oldDNS := config.DNS
		oldClients := config.Clients
		oldHTTP := config.HTTPConfig

		config.Lock()
		config.DNS = restored.DNS
		config.Clients = restored.Clients
		config.HTTPConfig = restored.HTTPConfig
		config.fileData = nil
		config.Unlock()

		err = web.reconfigureDNSServer(ctx)

		config.Lock()
		config.DNS = oldDNS
		config.Clients = oldClients
		config.HTTPConfig = oldHTTP
		config.Unlock()

		if err != nil {
			return fmt.Errorf("applying dns configuration: %w", err)
		}
	}

	shouldRestartPlainHTTP := web.conf.BindAddr != restored.HTTPConfig.Address
	web.conf.BindAddr = restored.HTTPConfig.Address
	if shouldRestartPlainHTTP && web.httpServer != nil {
		go shutdownSrv(context.Background(), web.logger, web.httpServer)
	}
	if restartHTTPS {
		go web.tlsConfigChanged(context.Background())
	}

	return nil
}
