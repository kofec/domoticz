#pragma once

#include <json/json.h>
#include <atomic>
#include <condition_variable>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

struct TuyaLanDevice
{
	std::string id;
	std::string ip;
	double version = 3.3;
};

// Small synchronous TinyTuya LAN client for protocol 3.3 and 3.4.
// A client instance represents one transaction; 3.4 negotiates a fresh
// session key on each connection, so the long-term local key is never used
// as the working key after negotiation.
class CTuyaLanClient
{
public:
	CTuyaLanClient(std::string deviceId, std::string localKey, double protocolVersion);

	bool Query(const std::string &address, unsigned short port, Json::Value &dps, std::string &error,
		const std::vector<int> &updateDps = {});
	bool SetDP(const std::string &address, unsigned short port, int dp, const Json::Value &value, std::string &error);

	static std::map<std::string, TuyaLanDevice> Discover(int timeoutSeconds = 12,
		const std::set<std::string> &expectedIds = {});

private:
	std::string m_deviceId;
	std::string m_localKey;
	double m_protocolVersion;
	unsigned int m_sequence = 1;
};

// Persistent TinyTuya LAN session for a single v3.3 / v3.4 device.
// Runs a dedicated listener thread that keeps TCP:6668 open with 20 s
// heartbeats, dispatches instant DP push frames (cmd 8), sends periodic
// UPDATEDPS + DP_QUERY_NEW/DP_QUERY refreshes, and executes SetDP commands
// over the same live session.
class CTuyaLanSession
{
public:
	using DpsCallback = std::function<void(const Json::Value &dps, bool fullStatus)>;
	using StateCallback = std::function<void(bool connected, const std::string &error)>;
	using AliveCallback = std::function<void()>;

	CTuyaLanSession(std::string deviceId, std::string localKey, std::string address, unsigned short port,
		double protocolVersion, int refreshSeconds, std::vector<int> updateDps,
		DpsCallback onDps, StateCallback onState, AliveCallback onAlive);
	~CTuyaLanSession();

	void Start();
	void Stop();
	bool IsConnected() const { return m_connected.load(); }
	std::string Address() const { return m_address; }
	double ProtocolVersion() const { return m_protocolVersion; }

	bool SetDP(int dp, const Json::Value &value, std::string &error);

private:
	struct PendingCommand
	{
		bool active = false;
		bool sent = false;
		bool done = false;
		bool ok = false;
		int dp = 1;
		Json::Value value;
		std::string error;
	};

	void Run();

	std::string m_deviceId;
	std::string m_localKey;
	std::string m_address;
	unsigned short m_port;
	double m_protocolVersion;
	int m_refreshSeconds;
	std::vector<int> m_updateDps;
	DpsCallback m_onDps;
	StateCallback m_onState;
	AliveCallback m_onAlive;

	std::atomic<bool> m_stopping{ false };
	std::atomic<bool> m_connected{ false };
	std::mutex m_cmdCallMutex;
	std::mutex m_cmdMutex;
	std::condition_variable m_cmdCv;
	PendingCommand m_pendingCmd;
	std::thread m_thread;
};
