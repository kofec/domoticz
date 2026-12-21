#include "stdafx.h"
#include "TuyaLocal.h"

#include "TuyaLan.h"
#include "hardwaretypes.h"
#include "../main/Logger.h"
#include "../main/RFXNames.h"
#include "../main/RFXtrx.h"
#include "../main/SQLHelper.h"
#include "../main/mainworker.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <cstdio>
#include <ctime>
#include <map>
#include <set>
#include <utility>

namespace
{
constexpr unsigned char TUYA_LOCAL_UNIT_SWITCH = 1;
constexpr unsigned char TUYA_LOCAL_UNIT_TEMP = 1;
constexpr unsigned char TUYA_LOCAL_UNIT_HUM = 2;
constexpr unsigned char TUYA_LOCAL_UNIT_TEMP_HUM = 3;
constexpr unsigned char TUYA_LOCAL_UNIT_CURRENT_A = 11;
constexpr unsigned char TUYA_LOCAL_UNIT_POWER_W = 12;
constexpr unsigned char TUYA_LOCAL_UNIT_VOLTAGE_V = 13;
constexpr unsigned char TUYA_LOCAL_UNIT_KWH = 14;
constexpr unsigned char TUYA_LOCAL_UNIT_CURRENT_MA = 15;
constexpr int TUYA_LOCAL_SWITCH_IMAGE = 9;

void ParsePropertyValues(const Json::Value &prop, int &scale, std::string &unit)
{
	scale = 0;
	unit.clear();
	if (!prop.isObject() || !prop.isMember("values") || !prop["values"].isString())
		return;
	const std::string raw = prop["values"].asString();
	if (raw.empty())
		return;
	Json::Value parsed;
	Json::CharReaderBuilder builder;
	std::string errors;
	std::unique_ptr<Json::CharReader> reader(builder.newCharReader());
	if (!reader->parse(raw.data(), raw.data() + raw.size(), &parsed, &errors) || !parsed.isObject())
		return;
	if (parsed.isMember("scale") && parsed["scale"].isInt())
		scale = std::max(0, std::min(4, parsed["scale"].asInt()));
	if (parsed.isMember("unit") && parsed["unit"].isString())
		unit = parsed["unit"].asString();
}

bool JsonToDouble(const Json::Value &value, double &out)
{
	if (value.isNumeric())
	{
		out = value.asDouble();
		return true;
	}
	if (value.isString())
	{
		const std::string text = value.asString();
		if (text.empty())
			return false;
		char *end = nullptr;
		out = std::strtod(text.c_str(), &end);
		return end != text.c_str();
	}
	return false;
}

double ScaleValue(const double raw, const int scale)
{
	return scale > 0 ? raw / std::pow(10.0, scale) : raw;
}

std::string FormatDouble(const double value, const int decimals)
{
	char buf[32];
	snprintf(buf, sizeof(buf), "%.*f", std::max(0, std::min(4, decimals)), value);
	return buf;
}

std::string DeviceLabel(const std::string &name, const std::string &id)
{
	if (id.empty())
		return name;
	const std::string tail = id.size() > 6 ? id.substr(id.size() - 6) : id;
	return name + " [" + tail + "]";
}

unsigned char ParseBatteryLevel(const Json::Value &status)
{
	if (!status.isArray())
		return 255;
	for (const auto &item : status)
	{
		if (!item.isObject() || !item.isMember("code") || !item["code"].isString() || !item.isMember("value"))
			continue;
		const std::string code = item["code"].asString();
		if (code == "battery_state" && item["value"].isString())
		{
			std::string state = item["value"].asString();
			std::transform(state.begin(), state.end(), state.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
			if (state == "high")
				return 100;
			if (state == "middle")
				return 50;
			if (state == "low")
				return 5;
		}
		else if (code == "battery_percentage" || code == "va_battery" || code == "residual_electricity")
		{
			double val = 0.0;
			if (JsonToDouble(item["value"], val))
				return static_cast<unsigned char>(std::max(0L, std::min(100L, std::lround(val))));
		}
		else if (code == "battery")
		{
			double val = 0.0;
			if (JsonToDouble(item["value"], val))
				return static_cast<unsigned char>(std::max(0L, std::min(100L, std::lround(val * 10.0))));
		}
	}
	return 255;
}
} // namespace

CTuyaLocal::CTuyaLocal(const int ID, std::string address, const unsigned short port, std::string deviceId, std::string localKey,
	const int pollSeconds, const int protocol, const int switchDp)
	: m_address(std::move(address)), m_port(port ? port : 6668), m_deviceId(std::move(deviceId)), m_localKey(std::move(localKey)),
	  m_pollSeconds(pollSeconds), m_protocol(protocol == 34 ? 3.4 : 3.3), m_switchDp(switchDp)
{
	m_HwdID = ID;
	if (m_pollSeconds < 5)
		m_pollSeconds = 30;
	if (m_switchDp < 1)
		m_switchDp = 1;
}

CTuyaLocal::CTuyaLocal(const int ID, std::string accessId, std::string accessSecret, std::string extra, const int region,
	const int cloudPollSeconds, const int localRefreshSeconds, const int debugLevel)
	: m_accessId(std::move(accessId)), m_accessSecret(std::move(accessSecret)), m_pollSeconds(cloudPollSeconds),
	  m_region(region), m_localRefreshSeconds(localRefreshSeconds), m_debugLevel(debugLevel), m_protocol(3.3), m_switchDp(1), m_cloudConfigured(true)
{
	m_HwdID = ID;
	Json::Value settings;
	Json::CharReaderBuilder builder;
	std::string errors;
	std::unique_ptr<Json::CharReader> reader(builder.newCharReader());
	if (reader->parse(extra.data(), extra.data() + extra.size(), &settings, &errors) && settings.isObject())
		m_searchDeviceId = settings.isMember("search_device_id") && settings["search_device_id"].isString()
			? settings["search_device_id"].asString() : std::string();
	if (m_pollSeconds < 60)
		m_pollSeconds = 900;
}

bool CTuyaLocal::StartHardware()
{
	if (m_cloudConfigured)
	{
		if (m_accessId.empty() || m_accessSecret.empty() || m_searchDeviceId.empty() || m_region < 0 || m_region > 2)
		{
			Log(LOG_ERROR, "TinyTuya requires a region, Access ID, Access Secret and Search DeviceID");
			return false;
		}
		static const char *regions[] = { "eu", "us", "cn" };
		m_cloud = std::make_unique<CTuyaCloudClient>(regions[m_region], m_accessId, m_accessSecret);
		std::vector<TuyaCloudDevice> devices;
		std::string error;
		if (!m_cloud->GetDevices(m_searchDeviceId, devices, error))
		{
			Log(LOG_ERROR, "TinyTuya Cloud device discovery failed: %s", error.c_str());
			return false;
		}
		m_cloudDevices.clear();
		unsigned int switchCount = 0;
		unsigned int sensorCount = 0;
		for (const auto &device : devices)
		{
			if (device.category != "cz" && device.category != "wsdcg")
			{
				Log(LOG_STATUS, "TinyTuya skipped unsupported device: %s (cat=%s)",
					DeviceLabel(device.name, device.id).c_str(), device.category.c_str());
				continue;
			}
			Json::Value specification;
			if (!m_cloud->GetSpecification(device.id, specification, error))
			{
				Log(LOG_ERROR, "TinyTuya could not read capabilities for %s: %s",
					DeviceLabel(device.name, device.id).c_str(), error.c_str());
				continue;
			}
			if (device.category == "cz")
			{
				std::string switchCode;
				if (specification["functions"].isArray())
				{
					for (const auto &function : specification["functions"])
					{
						if (!function.isObject() || !function["code"].isString())
							continue;
						const std::string code = function["code"].asString();
						if (code == "switch" || code == "switch_1" || code == "switch_on")
						{
							switchCode = code;
							break;
						}
					}
				}
				if (switchCode.empty())
					continue;
				ManagedDevice managed;
				managed.kind = DeviceKind::Switch;
				managed.cloud = device;
				managed.domoticzId = device.id;
				managed.switchCode = switchCode;
				std::map<std::string, int> codeToDp;
				std::string dpError;
				if (!m_cloud->GetDpMapping(device.id, codeToDp, dpError) && m_debugLevel >= 2)
				{
					Log(LOG_NORM, "TinyTuya DP mapping fallback for %s: %s",
						DeviceLabel(device.name, device.id).c_str(), dpError.c_str());
				}
				const auto resolveDp = [&codeToDp](const std::string &code, const int fallback) -> int {
					const auto it = codeToDp.find(code);
					return (it != codeToDp.end() && it->second > 0) ? it->second : fallback;
				};
				managed.switchDp = resolveDp(switchCode, 1);
				std::string caps = switchCode + "(dp" + std::to_string(managed.switchDp) + ")";
				if (specification["status"].isArray())
				{
					for (const auto &prop : specification["status"])
					{
						if (!prop.isObject() || !prop["code"].isString())
							continue;
						const std::string code = prop["code"].asString();
						if (code == "cur_power")
						{
							managed.powerProp.code = code;
							ParsePropertyValues(prop, managed.powerProp.scale, managed.powerProp.unit);
							managed.powerProp.dpId = resolveDp(code, 19);
							caps += ", W(dp" + std::to_string(managed.powerProp.dpId) + "), kWh";
						}
						else if (code == "cur_voltage")
						{
							managed.voltageProp.code = code;
							ParsePropertyValues(prop, managed.voltageProp.scale, managed.voltageProp.unit);
							managed.voltageProp.dpId = resolveDp(code, 20);
							caps += ", V(dp" + std::to_string(managed.voltageProp.dpId) + ")";
						}
						else if (code == "cur_current")
						{
							managed.currentProp.code = code;
							ParsePropertyValues(prop, managed.currentProp.scale, managed.currentProp.unit);
							managed.currentProp.dpId = resolveDp(code, 18);
							caps += std::string(managed.currentProp.unit == "mA" ? ", mA" : ", A") +
								"(dp" + std::to_string(managed.currentProp.dpId) + ")";
						}
					}
				}
				Log(LOG_STATUS, "TinyTuya device: %s (cat=%s): %s",
					DeviceLabel(device.name, device.id).c_str(), device.category.c_str(), caps.c_str());
				m_cloudDevices.push_back(std::move(managed));
				++switchCount;
			}
			else if (device.category == "wsdcg")
			{
				ManagedDevice managed;
				managed.kind = DeviceKind::TempHumSensor;
				managed.cloud = device;
				managed.domoticzId = device.id;
				std::string caps;
				if (specification["status"].isArray())
				{
					for (const auto &prop : specification["status"])
					{
						if (!prop.isObject() || !prop["code"].isString())
							continue;
						const std::string code = prop["code"].asString();
						if (managed.tempProp.code.empty() && (code == "va_temperature" || code == "temp_current" || code == "local_temp"))
						{
							managed.tempProp.code = code;
							ParsePropertyValues(prop, managed.tempProp.scale, managed.tempProp.unit);
							if (!caps.empty())
								caps += ", ";
							caps += code;
						}
						else if (managed.humProp.code.empty() && (code == "va_humidity" || code == "humidity_value" || code == "local_hum" || code == "humidity"))
						{
							managed.humProp.code = code;
							ParsePropertyValues(prop, managed.humProp.scale, managed.humProp.unit);
							if (!caps.empty())
								caps += ", ";
							caps += code;
						}
					}
				}
				if (!managed.tempProp.code.empty() || !managed.humProp.code.empty())
				{
					Log(LOG_STATUS, "TinyTuya device: %s (cat=%s, cloud-only): %s",
						DeviceLabel(device.name, device.id).c_str(), device.category.c_str(), caps.c_str());
					m_cloudDevices.push_back(std::move(managed));
					++sensorCount;
				}
			}
		}
		if (m_cloudDevices.empty())
		{
			Log(LOG_ERROR, "TinyTuya Cloud returned no supported devices (categories: cz, wsdcg)");
			return false;
		}
		Log(LOG_STATUS, "TinyTuya Cloud discovered %u account devices (%u switches, %u temp/hum sensors)",
			static_cast<unsigned int>(devices.size()), switchCount, sensorCount);
		m_port = 6668;
		m_lastLanDiscovery = std::chrono::steady_clock::time_point{};
	}
	if (!m_cloudConfigured && (m_address.empty() || m_deviceId.empty() || m_localKey.size() != 16))
	{
		Log(LOG_ERROR, "TinyTuya LAN requires an address, device ID and 16-character local key");
		return false;
	}
	RequestStart();
	CreateDevices();
	m_thread = std::make_shared<std::thread>(&CTuyaLocal::Do_Work, this);
	SetThreadNameInt(m_thread->native_handle());
	m_bIsStarted = true;
	sOnConnected(this);
	return true;
}

bool CTuyaLocal::StopHardware()
{
	if (m_thread)
	{
		RequestStop();
		m_thread->join();
		m_thread.reset();
	}
	StopLanSessions();
	m_bIsStarted = false;
	return true;
}

void CTuyaLocal::StopLanSessions()
{
	std::vector<std::shared_ptr<CTuyaLanSession>> sessions;
	{
		std::lock_guard<std::mutex> lock(m_lanMutex);
		for (auto &device : m_cloudDevices)
		{
			if (device.lanSession)
			{
				sessions.push_back(std::move(device.lanSession));
				device.lanConnected = false;
				device.lanSeenDps.clear();
				device.lanCoversAll = false;
			}
		}
	}
	for (auto &session : sessions)
		session->Stop();
}

void CTuyaLocal::Do_Work()
{
	if (m_cloudConfigured)
	{
		Log(LOG_STATUS, "TinyTuya native worker started (%u devices, cloud poll %d s, LAN refresh %d s)",
			static_cast<unsigned int>(m_cloudDevices.size()), m_pollSeconds, m_localRefreshSeconds);
	}
	else
	{
		Log(LOG_STATUS, "TinyTuya worker started for %s:%u (protocol %.1f, poll %d s)",
			m_address.c_str(), m_port, m_protocol, m_pollSeconds);
	}
	while (!IsStopRequested(1000))
	{
		m_LastHeartbeat = mytime(nullptr);
		if (m_cloudConfigured && m_localRefreshSeconds > 0 && --m_secondsToLocalRefresh <= 0)
		{
			m_secondsToLocalRefresh = 60;
			PollLan();
		}
		if (--m_secondsToPoll <= 0)
		{
			m_secondsToPoll = m_pollSeconds;
			if (m_cloudConfigured)
				PollCloud();
			else
				PollLan();
		}
	}
	Log(LOG_STATUS, "TinyTuya LAN worker stopped");
}

void CTuyaLocal::EnsureDevice(const std::string &deviceId, const unsigned char unit, const unsigned char devType,
	const unsigned char subType, const int switchType, const int nValue, const char *sValue, const std::string &name,
	const int used, const int customImage, const std::string &rawOptions)
{
	const auto rows = m_sql.safe_query("SELECT ID, SubType, CustomImage, Options FROM DeviceStatus WHERE (HardwareID==%d) AND (DeviceID=='%q') AND (Unit==%d)",
		m_HwdID, deviceId.c_str(), unit);
	if (!rows.empty())
	{
		if (devType == pTypeGeneralSwitch && subType == sSwitchGeneralSwitch &&
			atoi(rows[0][1].c_str()) == sSwitchTypeAC && atoi(rows[0][2].c_str()) == 0)
		{
			m_sql.safe_query("UPDATE DeviceStatus SET SubType=%d, CustomImage=%d WHERE ID=%s",
				static_cast<int>(subType), customImage, rows[0][0].c_str());
		}
		if (!rawOptions.empty() && devType == pTypeGeneral && subType == sTypeCustom &&
			rows[0][3] != rawOptions)
		{
			m_sql.safe_query("UPDATE DeviceStatus SET Options='%q' WHERE ID=%s",
				rawOptions.c_str(), rows[0][0].c_str());
		}
		return;
	}
	const uint64_t rowId = m_sql.InsertDevice(m_HwdID, 0, deviceId.c_str(), unit, devType, subType,
		switchType, nValue, sValue, name, 12, 255, used);
	if (rowId == static_cast<uint64_t>(-1))
		return;
	if (customImage != 0)
		m_sql.safe_query("UPDATE DeviceStatus SET CustomImage=%d WHERE ID=%llu", customImage, static_cast<unsigned long long>(rowId));
	if (!rawOptions.empty())
		m_sql.safe_query("UPDATE DeviceStatus SET Options='%q' WHERE ID=%llu", rawOptions.c_str(), static_cast<unsigned long long>(rowId));
}

void CTuyaLocal::CreateDevices()
{
	if (m_cloudConfigured)
	{
		for (const auto &device : m_cloudDevices)
		{
			const std::string legacyId = MakeDomoticzId(device.cloud.id);
			if (legacyId != device.domoticzId)
			{
				const auto existingNew = m_sql.safe_query("SELECT ID FROM DeviceStatus WHERE (HardwareID==%d) AND (DeviceID=='%q')",
					m_HwdID, device.domoticzId.c_str());
				if (existingNew.empty())
				{
					const auto existingLegacy = m_sql.safe_query("SELECT ID FROM DeviceStatus WHERE (HardwareID==%d) AND (DeviceID=='%q')",
						m_HwdID, legacyId.c_str());
					if (!existingLegacy.empty())
					{
						m_sql.safe_query("UPDATE DeviceStatus SET DeviceID='%q' WHERE (HardwareID==%d) AND (DeviceID=='%q')",
							device.domoticzId.c_str(), m_HwdID, legacyId.c_str());
						Log(LOG_STATUS, "TinyTuya migrated DeviceID %s -> %s for %s",
							legacyId.c_str(), device.domoticzId.c_str(), device.cloud.name.c_str());
					}
				}
			}
			if (device.kind == DeviceKind::Switch)
			{
				EnsureDevice(device.domoticzId, TUYA_LOCAL_UNIT_SWITCH, pTypeGeneralSwitch, sSwitchGeneralSwitch,
					STYPE_OnOff, 0, "0", device.cloud.name, 1, TUYA_LOCAL_SWITCH_IMAGE);
				if (!device.powerProp.code.empty())
				{
					EnsureDevice(device.domoticzId, TUYA_LOCAL_UNIT_POWER_W, pTypeUsage, sTypeElectric,
						0, 0, "0", device.cloud.name + " (W)", 1);
					EnsureDevice(device.domoticzId, TUYA_LOCAL_UNIT_KWH, pTypeGeneral, sTypeKwh,
						0, 0, "0;0", device.cloud.name + " (kWh)", 1);
				}
				if (!device.voltageProp.code.empty())
				{
					EnsureDevice(device.domoticzId, TUYA_LOCAL_UNIT_VOLTAGE_V, pTypeGeneral, sTypeVoltage,
						0, 0, "0", device.cloud.name + " (V)", 1);
				}
				if (!device.currentProp.code.empty())
				{
					if (device.currentProp.unit == "mA")
					{
						EnsureDevice(device.domoticzId, TUYA_LOCAL_UNIT_CURRENT_MA, pTypeGeneral, sTypeCustom,
							0, 0, "0", device.cloud.name + " (mA)", 1, 0, "1;mA");
					}
					else
					{
						EnsureDevice(device.domoticzId, TUYA_LOCAL_UNIT_CURRENT_A, pTypeGeneral, sTypeCurrent,
							0, 0, "0", device.cloud.name + " (A)", 1);
					}
				}
			}
			else if (device.kind == DeviceKind::TempHumSensor)
			{
				const bool hasTemp = !device.tempProp.code.empty();
				const bool hasHum = !device.humProp.code.empty();
				if (hasTemp)
				{
					EnsureDevice(device.domoticzId, TUYA_LOCAL_UNIT_TEMP, pTypeTEMP, sTypeTEMP5,
						0, 0, "0.0", device.cloud.name + " (Temperature)", hasHum ? 0 : 1);
				}
				if (hasHum)
				{
					EnsureDevice(device.domoticzId, TUYA_LOCAL_UNIT_HUM, pTypeHUM, sTypeHUM1,
						0, 0, "0", device.cloud.name + " (Humidity)", 0);
				}
				if (hasTemp && hasHum)
				{
					EnsureDevice(device.domoticzId, TUYA_LOCAL_UNIT_TEMP_HUM, pTypeTEMP_HUM, sTypeTH5,
						0, 0, "0.0;0;0", device.cloud.name + " (Temperature + Humidity)", 1);
				}
			}
		}
		return;
	}
	const auto rows = m_sql.safe_query("SELECT ID FROM DeviceStatus WHERE (HardwareID==%d) AND (Unit==%d)", m_HwdID, TUYA_LOCAL_UNIT_SWITCH);
	if (!rows.empty())
		return;
	char deviceId[20];
	snprintf(deviceId, sizeof(deviceId), "%04X%04X", m_HwdID & 0xFFFF, TUYA_LOCAL_UNIT_SWITCH);
	m_sql.InsertDevice(m_HwdID, 0, deviceId, TUYA_LOCAL_UNIT_SWITCH, pTypeGeneralSwitch, sSwitchTypeAC, STYPE_OnOff,
		0, "0", m_Name + " - Power", 12, 255, 1);
}

bool CTuyaLocal::IsSwitchOn(const Json::Value &value) const
{
	if (value.isBool())
		return value.asBool();
	if (value.isInt() || value.isUInt() || value.isInt64() || value.isUInt64())
		return value.asInt64() != 0;
	if (value.isString())
	{
		std::string text = value.asString();
		std::transform(text.begin(), text.end(), text.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
		return text == "true" || text == "on" || text == "1";
	}
	return false;
}

std::string CTuyaLocal::MakeDomoticzId(const std::string &deviceId)
{
	uint32_t hash = 2166136261U;
	for (const unsigned char c : deviceId)
	{
		hash ^= c;
		hash *= 16777619U;
	}
	char result[9];
	snprintf(result, sizeof(result), "%08X", hash);
	return result;
}

int32_t CTuyaLocal::MakeCommandId(const std::string &domoticzId)
{
	return static_cast<int32_t>(std::strtoul(domoticzId.c_str(), nullptr, 16));
}

void CTuyaLocal::UpdateSwitch(const std::string &deviceId, const std::string &deviceName, const bool on)
{
	const auto rows = m_sql.safe_query("SELECT DeviceID, Type, SubType, nValue, sValue, Name FROM DeviceStatus WHERE (HardwareID==%d) AND (DeviceID=='%q') AND (Unit==%d)",
		m_HwdID, deviceId.c_str(), TUYA_LOCAL_UNIT_SWITCH);
	if (rows.empty() || (atoi(rows[0][3].c_str()) == (on ? 1 : 0)))
		return;
	const std::string value = on ? "1" : "0";
	std::string devname = rows[0][5]; // UpdateValue takes the name by non-const reference
	const uint64_t rowId = m_sql.UpdateValue(m_HwdID, 0, rows[0][0].c_str(), TUYA_LOCAL_UNIT_SWITCH,
		static_cast<unsigned char>(atoi(rows[0][1].c_str())), static_cast<unsigned char>(atoi(rows[0][2].c_str())),
		12, 255, on ? 1 : 0, value.c_str(), devname, true, deviceName.c_str());
	if (rowId != static_cast<uint64_t>(-1))
		m_mainworker.sOnDeviceReceived(m_HwdID, rowId, devname, nullptr);
}

void CTuyaLocal::UpdateSensor(const std::string &deviceId, const unsigned char unit, const std::string &deviceName,
	const int nValue, const std::string &sValue, const unsigned char batteryLevel)
{
	const auto rows = m_sql.safe_query("SELECT DeviceID, Type, SubType, Name FROM DeviceStatus WHERE (HardwareID==%d) AND (DeviceID=='%q') AND (Unit==%d)",
		m_HwdID, deviceId.c_str(), unit);
	if (rows.empty())
		return;
	std::string devname = rows[0][3];
	const uint64_t rowId = m_sql.UpdateValue(m_HwdID, 0, rows[0][0].c_str(), unit,
		static_cast<unsigned char>(atoi(rows[0][1].c_str())), static_cast<unsigned char>(atoi(rows[0][2].c_str())),
		12, batteryLevel, nValue, sValue.c_str(), devname, false, deviceName.c_str());
	if (rowId != static_cast<uint64_t>(-1))
		m_mainworker.sOnDeviceReceived(m_HwdID, rowId, devname, nullptr);
}

double CTuyaLocal::UpdateKwh(const std::string &deviceId, const std::string &deviceName,
	const double watts, const unsigned char batteryLevel)
{
	int nVal = 0;
	std::string prevSVal;
	struct tm lastTm{};
	double totalWh = 0.0;
	if (m_sql.GetLastValue(m_HwdID, deviceId.c_str(), TUYA_LOCAL_UNIT_KWH, pTypeGeneral, sTypeKwh, nVal, prevSVal, lastTm))
	{
		const size_t sep = prevSVal.find(';');
		if (sep != std::string::npos && sep + 1 < prevSVal.size())
			totalWh = std::strtod(prevSVal.c_str() + sep + 1, nullptr);
		lastTm.tm_isdst = -1;
		const time_t lastTime = std::mktime(&lastTm);
		if (lastTime != static_cast<time_t>(-1))
		{
			const double dt = std::difftime(mytime(nullptr), lastTime);
			if (dt > 0.0 && dt <= 86400.0 && watts >= 0.0)
				totalWh += watts * (dt / 3600.0);
		}
	}
	const std::string sVal = FormatDouble(watts, 1) + ";" + FormatDouble(totalWh, 2);
	UpdateSensor(deviceId, TUYA_LOCAL_UNIT_KWH, deviceName, 0, sVal, batteryLevel);
	return totalWh;
}

void CTuyaLocal::Poll()
{
	if (m_cloudConfigured)
		PollCloud();
	else
		PollLan();
}

void CTuyaLocal::PollCloud()
{
	if (!m_cloud)
		return;
	for (auto &device : m_cloudDevices)
	{
		const std::string label = DeviceLabel(device.cloud.name, device.cloud.id);
		if (m_localRefreshSeconds > 0 && device.kind == DeviceKind::Switch)
		{
			bool skipCloud = false;
			bool backInCloud = false;
			{
				std::lock_guard<std::mutex> lock(m_lanMutex);
				const auto now = std::chrono::steady_clock::now();
				const auto maxLanAge = std::chrono::seconds(std::max(m_localRefreshSeconds * 2 + 60, 600));
				const bool lanFresh = (device.lastLanSuccess != std::chrono::steady_clock::time_point{}) &&
					((now - device.lastLanSuccess) <= maxLanAge);
				if (device.lanState == LanState::Available && device.lanConnected && device.lanCoversAll && lanFresh)
				{
					skipCloud = true;
					device.cloudSkippedByLan = true;
				}
				else if (device.cloudSkippedByLan)
				{
					device.cloudSkippedByLan = false;
					backInCloud = true;
				}
			}
			if (skipCloud)
			{
				if (m_debugLevel >= 2)
					Log(LOG_NORM, "TinyTuya Cloud poll skipped for %s (covered by LAN)", label.c_str());
				continue;
			}
			if (backInCloud)
				Log(LOG_STATUS, "TinyTuya LAN: %s is back in Cloud poll (LAN unavailable or stale)", label.c_str());
		}
		Json::Value status;
		std::string error;
		if (!m_cloud->GetStatus(device.cloud.id, status, error))
		{
			Log(LOG_ERROR, "TinyTuya Cloud status query failed for %s: %s", label.c_str(), error.c_str());
			continue;
		}
		if (!status.isArray())
			continue;
		const unsigned char batteryLevel = ParseBatteryLevel(status);
		if (device.kind == DeviceKind::Switch)
		{
			std::string summary;
			const auto appendSummary = [&summary](const std::string &part) {
				if (!summary.empty())
					summary += ", ";
				summary += part;
			};
			for (const auto &item : status)
			{
				if (!item.isObject() || !item.isMember("code") || !item["code"].isString() || !item.isMember("value"))
					continue;
				const std::string code = item["code"].asString();
				double raw = 0.0;
				if (code == device.switchCode)
				{
					const bool on = IsSwitchOn(item["value"]);
					UpdateSwitch(device.domoticzId, device.cloud.name, on);
					appendSummary(std::string("switch=") + (on ? "On" : "Off"));
				}
				else if (!device.powerProp.code.empty() && code == device.powerProp.code && JsonToDouble(item["value"], raw))
				{
					const double watts = ScaleValue(raw, device.powerProp.scale);
					const std::string wStr = FormatDouble(watts, std::max(1, device.powerProp.scale));
					UpdateSensor(device.domoticzId, TUYA_LOCAL_UNIT_POWER_W, device.cloud.name, 0, wStr, batteryLevel);
					const double totalWh = UpdateKwh(device.domoticzId, device.cloud.name, watts, batteryLevel);
					appendSummary(wStr + " W");
					appendSummary("total=" + FormatDouble(totalWh, 2) + " Wh");
				}
				else if (!device.voltageProp.code.empty() && code == device.voltageProp.code && JsonToDouble(item["value"], raw))
				{
					const double volts = ScaleValue(raw, device.voltageProp.scale);
					const std::string vStr = FormatDouble(volts, std::max(1, device.voltageProp.scale));
					UpdateSensor(device.domoticzId, TUYA_LOCAL_UNIT_VOLTAGE_V, device.cloud.name, 0, vStr, batteryLevel);
					appendSummary(vStr + " V");
				}
				else if (!device.currentProp.code.empty() && code == device.currentProp.code && JsonToDouble(item["value"], raw))
				{
					const double current = ScaleValue(raw, device.currentProp.scale);
					const bool isMa = (device.currentProp.unit == "mA");
					const unsigned char unit = isMa ? TUYA_LOCAL_UNIT_CURRENT_MA : TUYA_LOCAL_UNIT_CURRENT_A;
					const std::string cStr = FormatDouble(current, device.currentProp.scale);
					UpdateSensor(device.domoticzId, unit, device.cloud.name, 0, cStr, batteryLevel);
					appendSummary(cStr + (isMa ? " mA" : " A"));
				}
			}
			if (!summary.empty())
				Log(LOG_NORM, "Cloud update %s: %s", label.c_str(), summary.c_str());
		}
		else if (device.kind == DeviceKind::TempHumSensor)
		{
			bool hasTempVal = false;
			bool hasHumVal = false;
			double tempVal = 0.0;
			int humVal = 0;
			for (const auto &item : status)
			{
				if (!item.isObject() || !item.isMember("code") || !item["code"].isString() || !item.isMember("value"))
					continue;
				const std::string code = item["code"].asString();
				double raw = 0.0;
				if (!device.tempProp.code.empty() && code == device.tempProp.code && JsonToDouble(item["value"], raw))
				{
					tempVal = ScaleValue(raw, device.tempProp.scale);
					hasTempVal = true;
				}
				else if (!device.humProp.code.empty() && code == device.humProp.code && JsonToDouble(item["value"], raw))
				{
					humVal = static_cast<int>(std::max(0L, std::min(100L, std::lround(ScaleValue(raw, device.humProp.scale)))));
					hasHumVal = true;
				}
			}
			const int tempDecimals = std::max(1, device.tempProp.scale);
			std::string summary;
			if (hasTempVal)
			{
				const std::string tStr = FormatDouble(tempVal, tempDecimals);
				UpdateSensor(device.domoticzId, TUYA_LOCAL_UNIT_TEMP, device.cloud.name, 0, tStr, batteryLevel);
				summary += tStr + " C";
			}
			if (hasHumVal)
			{
				const int humStat = static_cast<int>(Get_Humidity_Level(static_cast<unsigned char>(humVal)));
				UpdateSensor(device.domoticzId, TUYA_LOCAL_UNIT_HUM, device.cloud.name, humVal,
					std::to_string(humStat), batteryLevel);
				if (!summary.empty())
					summary += ", ";
				summary += std::to_string(humVal) + "%";
			}
			if (hasTempVal && hasHumVal)
			{
				const int humStat = static_cast<int>(Get_Humidity_Level(static_cast<unsigned char>(humVal)));
				const std::string sVal = FormatDouble(tempVal, tempDecimals) + ";" + std::to_string(humVal) + ";" + std::to_string(humStat);
				UpdateSensor(device.domoticzId, TUYA_LOCAL_UNIT_TEMP_HUM, device.cloud.name, 0, sVal, batteryLevel);
			}
			if (batteryLevel <= 100)
			{
				if (!summary.empty())
					summary += ", ";
				summary += "bat=" + std::to_string(batteryLevel) + "%";
			}
			if (!summary.empty())
				Log(LOG_NORM, "Cloud update %s: %s", label.c_str(), summary.c_str());
		}
	}
}

void CTuyaLocal::HandleLanAlive(const size_t deviceIndex)
{
	if (deviceIndex >= m_cloudDevices.size())
		return;
	std::lock_guard<std::mutex> lock(m_lanMutex);
	m_cloudDevices[deviceIndex].lastLanSuccess = std::chrono::steady_clock::now();
}

void CTuyaLocal::HandleLanState(const size_t deviceIndex, const bool connected, const std::string &error)
{
	if (deviceIndex >= m_cloudDevices.size())
		return;
	auto &device = m_cloudDevices[deviceIndex];
	const std::string label = DeviceLabel(device.cloud.name, device.cloud.id);
	std::string lanIp;
	double lanProtocol = 3.3;
	{
		std::lock_guard<std::mutex> lock(m_lanMutex);
		lanIp = device.lanIp;
		lanProtocol = device.lanProtocol;
		device.lanConnected = connected;
		if (connected)
		{
			device.lanConsecutiveFailures = 0;
			device.lastLanSuccess = std::chrono::steady_clock::now();
		}
		else
		{
			device.lanSeenDps.clear();
			device.lanCoversAll = false;
			++device.lanConsecutiveFailures;
		}
	}
	if (connected)
	{
		Log(LOG_STATUS, "TinyTuya LAN: %s (%s, v%.1f) connected (live push active)",
			label.c_str(), lanIp.c_str(), lanProtocol);
	}
	else if (!error.empty())
	{
		Log(LOG_STATUS, "TinyTuya LAN: %s (%s, v%.1f) disconnected: %s",
			label.c_str(), lanIp.c_str(), lanProtocol, error.c_str());
	}
}

void CTuyaLocal::HandleLanDps(const size_t deviceIndex, const Json::Value &dps, const bool fullStatus)
{
	if (deviceIndex >= m_cloudDevices.size() || !dps.isObject())
		return;
	auto &device = m_cloudDevices[deviceIndex];
	const std::string label = DeviceLabel(device.cloud.name, device.cloud.id);

	std::string lanIp;
	double lanProtocol = 3.3;
	{
		std::lock_guard<std::mutex> lock(m_lanMutex);
		lanIp = device.lanIp;
		lanProtocol = device.lanProtocol;
	}

	std::string summary;
	const auto appendSummary = [&summary](const std::string &part) {
		if (!summary.empty())
			summary += ", ";
		summary += part;
	};
	std::vector<int> receivedDpIds;

	const std::string switchDpStr = std::to_string(device.switchDp);
	if (dps.isMember(switchDpStr))
	{
		receivedDpIds.push_back(device.switchDp);
		const bool on = IsSwitchOn(dps[switchDpStr]);
		UpdateSwitch(device.domoticzId, device.cloud.name, on);
		appendSummary(std::string("switch=") + (on ? "On" : "Off"));
	}

	if (!device.currentProp.code.empty() && device.currentProp.dpId > 0)
	{
		double raw = 0.0;
		const std::string dpStr = std::to_string(device.currentProp.dpId);
		if (dps.isMember(dpStr) && JsonToDouble(dps[dpStr], raw))
		{
			receivedDpIds.push_back(device.currentProp.dpId);
			const double current = ScaleValue(raw, device.currentProp.scale);
			const bool isMa = (device.currentProp.unit == "mA");
			const unsigned char unit = isMa ? TUYA_LOCAL_UNIT_CURRENT_MA : TUYA_LOCAL_UNIT_CURRENT_A;
			const std::string cStr = FormatDouble(current, device.currentProp.scale);
			UpdateSensor(device.domoticzId, unit, device.cloud.name, 0, cStr, 255);
			appendSummary(cStr + (isMa ? " mA" : " A"));
		}
	}

	if (!device.powerProp.code.empty() && device.powerProp.dpId > 0)
	{
		double raw = 0.0;
		const std::string dpStr = std::to_string(device.powerProp.dpId);
		if (dps.isMember(dpStr) && JsonToDouble(dps[dpStr], raw))
		{
			receivedDpIds.push_back(device.powerProp.dpId);
			const double watts = ScaleValue(raw, device.powerProp.scale);
			const std::string wStr = FormatDouble(watts, std::max(1, device.powerProp.scale));
			UpdateSensor(device.domoticzId, TUYA_LOCAL_UNIT_POWER_W, device.cloud.name, 0, wStr, 255);
			const double totalWh = UpdateKwh(device.domoticzId, device.cloud.name, watts, 255);
			appendSummary(wStr + " W");
			appendSummary("total=" + FormatDouble(totalWh, 2) + " Wh");
		}
	}

	if (!device.voltageProp.code.empty() && device.voltageProp.dpId > 0)
	{
		double raw = 0.0;
		const std::string dpStr = std::to_string(device.voltageProp.dpId);
		if (dps.isMember(dpStr) && JsonToDouble(dps[dpStr], raw))
		{
			receivedDpIds.push_back(device.voltageProp.dpId);
			const double volts = ScaleValue(raw, device.voltageProp.scale);
			const std::string vStr = FormatDouble(volts, std::max(1, device.voltageProp.scale));
			UpdateSensor(device.domoticzId, TUYA_LOCAL_UNIT_VOLTAGE_V, device.cloud.name, 0, vStr, 255);
			appendSummary(vStr + " V");
		}
	}

	bool logCoversAll = false;
	bool logMissing = false;
	std::string missing;
	const auto appendMissing = [&missing](const std::string &code) {
		if (!missing.empty())
			missing += ", ";
		missing += code;
	};
	{
		std::lock_guard<std::mutex> lock(m_lanMutex);
		device.lastLanSuccess = std::chrono::steady_clock::now();
		device.lanConsecutiveFailures = 0;
		for (const int dpId : receivedDpIds)
			device.lanSeenDps.insert(dpId);

		if (device.lanSeenDps.find(device.switchDp) == device.lanSeenDps.end())
			appendMissing(device.switchCode);
		if (!device.currentProp.code.empty() &&
			(device.currentProp.dpId <= 0 || device.lanSeenDps.find(device.currentProp.dpId) == device.lanSeenDps.end()))
			appendMissing(device.currentProp.code);
		if (!device.powerProp.code.empty() &&
			(device.powerProp.dpId <= 0 || device.lanSeenDps.find(device.powerProp.dpId) == device.lanSeenDps.end()))
			appendMissing(device.powerProp.code);
		if (!device.voltageProp.code.empty() &&
			(device.voltageProp.dpId <= 0 || device.lanSeenDps.find(device.voltageProp.dpId) == device.lanSeenDps.end()))
			appendMissing(device.voltageProp.code);

		const bool coversAll = missing.empty();
		const bool prevCoversAll = device.lanCoversAll;
		const bool prevLogged = device.lanCoverageLogged;
		if (coversAll)
		{
			device.lanCoversAll = true;
			device.lanCoverageLogged = true;
			if (!prevCoversAll)
				logCoversAll = true;
		}
		else if (fullStatus)
		{
			device.lanCoversAll = false;
			device.lanCoverageLogged = true;
			if (!prevLogged || prevCoversAll)
				logMissing = true;
		}
	}
	if (logCoversAll)
		Log(LOG_STATUS, "TinyTuya LAN: %s sends all required values locally, skipping Cloud poll while LAN is active", label.c_str());
	else if (logMissing)
		Log(LOG_STATUS, "TinyTuya LAN: %s still needs Cloud poll for: %s", label.c_str(), missing.c_str());

	if (!summary.empty())
	{
		Log(LOG_NORM, "%s %s (%s, v%.1f): %s",
			fullStatus ? "LAN update" : "LAN push", label.c_str(), lanIp.c_str(), lanProtocol, summary.c_str());
	}
}

void CTuyaLocal::PollLan()
{
	if (m_cloudConfigured)
	{
		std::set<std::string> missingIds;
		{
			std::lock_guard<std::mutex> lock(m_lanMutex);
			for (const auto &device : m_cloudDevices)
			{
				if (device.kind == DeviceKind::Switch &&
					(device.lanIp.empty() || (!device.lanConnected && device.lanConsecutiveFailures >= 3)))
					missingIds.insert(device.cloud.id);
			}
		}
		const auto now = std::chrono::steady_clock::now();
		if (!missingIds.empty() && (m_lastLanDiscovery == std::chrono::steady_clock::time_point{} ||
			(now - m_lastLanDiscovery) >= std::chrono::seconds(300)))
		{
			m_lastLanDiscovery = now;
			const auto discovered = CTuyaLanClient::Discover(12, missingIds);
			if (m_debugLevel >= 3)
			{
				Log(LOG_NORM, "TinyTuya LAN UDP scan found %u broadcast device(s)",
					static_cast<unsigned int>(discovered.size()));
			}
			if (m_debugLevel >= 4)
			{
				for (const auto &entry : discovered)
				{
					Log(LOG_NORM, "TinyTuya LAN broadcast: id=%s ip=%s v%.1f",
						entry.second.id.c_str(), entry.second.ip.c_str(), entry.second.version);
				}
			}
			std::lock_guard<std::mutex> lock(m_lanMutex);
			for (auto &device : m_cloudDevices)
			{
				if (device.kind != DeviceKind::Switch)
					continue;
				const std::string label = DeviceLabel(device.cloud.name, device.cloud.id);
				const auto it = discovered.find(device.cloud.id);
				if (it == discovered.end())
				{
					if (device.lanIp.empty() && device.lanState != LanState::NotFound)
					{
						device.lanState = LanState::NotFound;
						Log(LOG_STATUS, "TinyTuya LAN: %s -> not found on LAN (cloud-only)", label.c_str());
					}
					continue;
				}
				const double version = it->second.version;
				const bool supported = (version == 3.3 || version == 3.4);
				const LanState newState = supported ? LanState::Available : LanState::UnsupportedVersion;
				const bool changed = (device.lanState != newState) || (device.lanIp != it->second.ip) || (device.lanProtocol != version);
				device.lanIp = it->second.ip;
				device.lanProtocol = version;
				device.lanState = newState;
				if (changed)
				{
					if (supported)
					{
						Log(LOG_STATUS, "TinyTuya LAN: %s -> %s (v%.1f, starting live session)",
							label.c_str(), device.lanIp.c_str(), device.lanProtocol);
					}
					else
					{
						Log(LOG_STATUS, "TinyTuya LAN: %s -> %s (v%.1f, unsupported on LAN, cloud-only)",
							label.c_str(), device.lanIp.c_str(), device.lanProtocol);
					}
				}
			}
		}

		std::vector<std::shared_ptr<CTuyaLanSession>> toStop;
		std::vector<size_t> startedIndices;
		for (size_t i = 0; i < m_cloudDevices.size(); ++i)
		{
			auto &device = m_cloudDevices[i];
			if (device.kind != DeviceKind::Switch)
				continue;

			std::string lanIp;
			double lanProtocol = 3.3;
			LanState lanState = LanState::Unknown;
			bool needNewSession = false;
			{
				std::lock_guard<std::mutex> lock(m_lanMutex);
				lanIp = device.lanIp;
				lanProtocol = device.lanProtocol;
				lanState = device.lanState;
				if (lanState == LanState::Available && !lanIp.empty())
				{
					if (!device.lanSession || device.lanSession->Address() != lanIp ||
						device.lanSession->ProtocolVersion() != lanProtocol)
					{
						if (device.lanSession)
						{
							toStop.push_back(std::move(device.lanSession));
							device.lanConnected = false;
							device.lanSeenDps.clear();
							device.lanCoversAll = false;
						}
						needNewSession = true;
					}
				}
				else if (device.lanSession)
				{
					toStop.push_back(std::move(device.lanSession));
					device.lanConnected = false;
					device.lanSeenDps.clear();
					device.lanCoversAll = false;
				}
			}

			for (auto &oldSession : toStop)
				oldSession->Stop();
			toStop.clear();

			if (!needNewSession)
				continue;

			std::vector<int> updateDps;
			if (!device.currentProp.code.empty() && device.currentProp.dpId > 0)
				updateDps.push_back(device.currentProp.dpId);
			if (!device.powerProp.code.empty() && device.powerProp.dpId > 0)
				updateDps.push_back(device.powerProp.dpId);
			if (!device.voltageProp.code.empty() && device.voltageProp.dpId > 0)
				updateDps.push_back(device.voltageProp.dpId);

			auto session = std::make_shared<CTuyaLanSession>(
				device.cloud.id, device.cloud.localKey, lanIp, m_port, lanProtocol, m_localRefreshSeconds,
				std::move(updateDps),
				[this, i](const Json::Value &dps, const bool fullStatus) { HandleLanDps(i, dps, fullStatus); },
				[this, i](const bool connected, const std::string &err) { HandleLanState(i, connected, err); },
				[this, i]() { HandleLanAlive(i); });
			{
				std::lock_guard<std::mutex> lock(m_lanMutex);
				device.lanSession = session;
			}
			session->Start();
			startedIndices.push_back(i);
		}

		// Give freshly started LAN sessions a brief window (up to 4 s) to complete initial
		// handshake + status query so PollCloud() immediately skips LAN-covered devices at startup.
		if (!startedIndices.empty())
		{
			const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(4);
			while (std::chrono::steady_clock::now() < deadline && !IsStopRequested(100))
			{
				bool allCovered = true;
				{
					std::lock_guard<std::mutex> lock(m_lanMutex);
					for (const size_t idx : startedIndices)
					{
						if (!m_cloudDevices[idx].lanCoversAll)
						{
							allCovered = false;
							break;
						}
					}
				}
				if (allCovered)
					break;
			}
		}
		return;
	}
	const std::string label = DeviceLabel(m_Name, m_deviceId);
	Json::Value dps;
	std::string error;
	bool ok = false;
	{
		std::lock_guard<std::mutex> ioLock(m_lanIoMutex);
		CTuyaLanClient client(m_deviceId, m_localKey, m_protocol);
		ok = client.Query(m_address, m_port, dps, error);
	}
	if (!ok)
	{
		Log(LOG_ERROR, "TinyTuya LAN query failed for %s (%s, v%.1f): %s", label.c_str(), m_address.c_str(), m_protocol, error.c_str());
		return;
	}
	const std::string dp = std::to_string(m_switchDp);
	if (!dps.isMember(dp))
	{
		Log(LOG_ERROR, "TinyTuya response from %s does not contain configured switch DP %s", label.c_str(), dp.c_str());
		return;
	}
	const bool on = IsSwitchOn(dps[dp]);
	UpdateSwitch(m_deviceId, m_Name, on);
	Log(LOG_NORM, "LAN update %s (%s, v%.1f): switch=%s", label.c_str(), m_address.c_str(), m_protocol, on ? "On" : "Off");
}

bool CTuyaLocal::SendSwitchCommand(const std::string &deviceId, const int unit, const std::string &switchcmd)
{
	if (unit != TUYA_LOCAL_UNIT_SWITCH)
		return false;
	bool value = false;
	if (switchcmd == "On")
		value = true;
	else if (switchcmd == "Off")
		value = false;
	else
		return false;

	if (m_cloudConfigured)
	{
		const auto device = std::find_if(m_cloudDevices.begin(), m_cloudDevices.end(), [&deviceId](const ManagedDevice &candidate) {
			return candidate.kind == DeviceKind::Switch &&
				(candidate.domoticzId == deviceId || MakeDomoticzId(candidate.cloud.id) == deviceId);
		});
		if (device == m_cloudDevices.end())
			return false;
		const std::string label = DeviceLabel(device->cloud.name, device->cloud.id);

		if (m_localRefreshSeconds > 0)
		{
			std::shared_ptr<CTuyaLanSession> session;
			std::string lanIp;
			double lanProtocol = 3.3;
			{
				std::lock_guard<std::mutex> lock(m_lanMutex);
				session = device->lanSession;
				lanIp = device->lanIp;
				lanProtocol = device->lanProtocol;
			}
			if (session && session->IsConnected())
			{
				std::string lanError;
				if (session->SetDP(device->switchDp, Json::Value(value), lanError))
				{
					UpdateSwitch(device->domoticzId, device->cloud.name, value);
					Log(LOG_NORM, "LAN command %s (%s, v%.1f): dp%d=%s",
						label.c_str(), lanIp.c_str(), lanProtocol, device->switchDp, value ? "On" : "Off");
					return true;
				}
				Log(LOG_ERROR, "TinyTuya LAN command failed for %s (%s, v%.1f): %s (falling back to Cloud)",
					label.c_str(), lanIp.c_str(), lanProtocol, lanError.c_str());
			}
		}

		std::string error;
		if (!m_cloud || !m_cloud->SendCommand(device->cloud.id, device->switchCode, Json::Value(value), error))
		{
			Log(LOG_ERROR, "TinyTuya Cloud command failed for %s: %s", label.c_str(), error.c_str());
			return false;
		}
		UpdateSwitch(device->domoticzId, device->cloud.name, value);
		Log(LOG_NORM, "Cloud command %s: %s=%s", label.c_str(), device->switchCode.c_str(), value ? "On" : "Off");
		m_secondsToPoll = 10;
		return true;
	}
	std::string error;
	bool lanOk = false;
	{
		std::lock_guard<std::mutex> ioLock(m_lanIoMutex);
		CTuyaLanClient client(m_deviceId, m_localKey, m_protocol);
		lanOk = client.SetDP(m_address, m_port, m_switchDp, Json::Value(value), error);
	}
	if (!lanOk)
	{
		Log(LOG_ERROR, "TinyTuya LAN command failed: %s", error.c_str());
		return false;
	}
	UpdateSwitch(deviceId, m_Name, value);
	Log(LOG_NORM, "LAN command %s (%s): dp%d=%s", m_Name.c_str(), m_address.c_str(), m_switchDp, value ? "On" : "Off");
	return true;
}

bool CTuyaLocal::WriteToHardware(const char *pdata, const unsigned char /*length*/)
{
	const tRBUF *packet = reinterpret_cast<const tRBUF *>(pdata);
	const _tGeneralSwitch *command = nullptr;
	std::string switchcmd;
	if (packet->ICMND.packettype == pTypeGeneralSwitch)
	{
		command = reinterpret_cast<const _tGeneralSwitch *>(pdata);
		if (command->cmnd == gswitch_sOn || command->cmnd == gswitch_sGroupOn)
			switchcmd = "On";
		else if (command->cmnd == gswitch_sOff || command->cmnd == gswitch_sGroupOff)
			switchcmd = "Off";
		else
			return false;
	}
	else
		return false;

	if (m_cloudConfigured)
	{
		const auto device = std::find_if(m_cloudDevices.begin(), m_cloudDevices.end(), [command](const ManagedDevice &candidate) {
			return candidate.kind == DeviceKind::Switch && MakeCommandId(MakeDomoticzId(candidate.cloud.id)) == command->id;
		});
		if (device == m_cloudDevices.end())
			return false;
		return SendSwitchCommand(device->domoticzId, command->unitcode, switchcmd);
	}
	return SendSwitchCommand(m_deviceId, command->unitcode, switchcmd);
}
