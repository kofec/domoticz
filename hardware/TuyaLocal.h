#pragma once

#include "DomoticzHardware.h"
#include "TuyaCloud.h"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

class CTuyaLanSession;

class CTuyaLocal : public CDomoticzHardwareBase
{
public:
	CTuyaLocal(int ID, std::string address, unsigned short port, std::string deviceId, std::string localKey, int pollSeconds, int protocol, int switchDp);
	CTuyaLocal(int ID, std::string accessId, std::string accessSecret, std::string extra, int region, int cloudPollSeconds, int localRefreshSeconds, int debugLevel);
	~CTuyaLocal() override = default;

	bool WriteToHardware(const char *pdata, unsigned char length) override;
	bool SendSwitchCommand(const std::string &deviceId, int unit, const std::string &switchcmd);

private:
	enum class DeviceKind
	{
		Switch,
		TempHumSensor,
	};

	enum class LanState
	{
		Unknown,
		Available,
		UnsupportedVersion,
		NotFound,
	};

	struct PropertySpec
	{
		std::string code;
		int scale = 0;
		std::string unit;
		int dpId = 0;
	};

	struct ManagedDevice
	{
		DeviceKind kind = DeviceKind::Switch;
		TuyaCloudDevice cloud;
		std::string domoticzId;
		std::string switchCode;
		int switchDp = 1;
		PropertySpec tempProp;
		PropertySpec humProp;
		PropertySpec powerProp;
		PropertySpec voltageProp;
		PropertySpec currentProp;
		std::string lanIp;
		double lanProtocol = 3.3;
		LanState lanState = LanState::Unknown;
		bool lanConnected = false;
		std::set<int> lanSeenDps;
		std::shared_ptr<CTuyaLanSession> lanSession;
		std::chrono::steady_clock::time_point lastLanSuccess{};
		int lanConsecutiveFailures = 0;
		bool lanCoversAll = false;
		bool lanCoverageLogged = false;
		bool cloudSkippedByLan = false;
	};

	bool StartHardware() override;
	bool StopHardware() override;
	void Do_Work();
	void Poll();
	void PollCloud();
	void PollLan();
	void StopLanSessions();
	void HandleLanDps(size_t deviceIndex, const Json::Value &dps, bool fullStatus);
	void HandleLanState(size_t deviceIndex, bool connected, const std::string &error);
	void HandleLanAlive(size_t deviceIndex);
	void CreateDevices();
	void EnsureDevice(const std::string &deviceId, unsigned char unit, unsigned char devType, unsigned char subType,
		int switchType, int nValue, const char *sValue, const std::string &name, int used,
		int customImage = 0, const std::string &rawOptions = std::string());
	void UpdateSwitch(const std::string &deviceId, const std::string &deviceName, bool on);
	void UpdateSensor(const std::string &deviceId, unsigned char unit, const std::string &deviceName,
		int nValue, const std::string &sValue, unsigned char batteryLevel);
	double UpdateKwh(const std::string &deviceId, const std::string &deviceName, double watts, unsigned char batteryLevel);
	bool IsSwitchOn(const Json::Value &value) const;
	static std::string MakeDomoticzId(const std::string &deviceId);
	static int32_t MakeCommandId(const std::string &domoticzId);

	std::string m_address;
	unsigned short m_port;
	std::string m_deviceId;
	std::string m_localKey;
	std::string m_accessId;
	std::string m_accessSecret;
	std::string m_searchDeviceId;
	int m_pollSeconds;
	int m_region = 0;
	int m_localRefreshSeconds = 0;
	int m_debugLevel = 0;
	std::unique_ptr<CTuyaCloudClient> m_cloud;
	std::vector<ManagedDevice> m_cloudDevices;
	double m_protocol;
	int m_switchDp;
	bool m_cloudConfigured = false;
	std::mutex m_lanMutex;
	std::mutex m_lanIoMutex;
	std::chrono::steady_clock::time_point m_lastLanDiscovery{};
	std::atomic<int> m_secondsToPoll{ 1 };
	std::atomic<int> m_secondsToLocalRefresh{ 1 };
	std::shared_ptr<std::thread> m_thread;
};
