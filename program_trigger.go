//go:build !ios_extension && !sidecar_http

// The four program schedule forms (DESIGN-COMPUTE §29.10). The scheduler supplies its last fire or the
// initial activation. Wall-clock schedules follow the person's named zone, independent of the runner's clock.

package sidecar

import (
	"errors"
	"math"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"
)

// A malformed schedule, an unknown zone or an interval outside the configured range.
var ErrProgramTriggerInvalid = errors.New("invalid program trigger")

// A parsed schedule. Immutable and safe for concurrent use.
type ProgramTrigger struct {
	location *time.Location
	interval time.Duration
	// Civil fields use a neutral calendar so even a date skipped in location can be represented.
	date   *time.Time
	days   [7]bool
	hour   int
	minute int
}

// Accepts daily HH:MM, weekly mon,wed HH:MM, every Nh or once YYYY-MM-DD HH:MM. The caller resolves
// the person's default zone at setup. Local would silently change meaning on another runner.
func ParseProgramTrigger(trigger string, zone string, settings *ProgramSettings) (*ProgramTrigger, error) {
	if !programTriggerZone(zone) {
		return nil, ErrProgramTriggerInvalid
	}
	location, err := time.LoadLocation(zone)
	if err != nil {
		return nil, ErrProgramTriggerInvalid
	}
	parsed := &ProgramTrigger{location: location}
	form, value, ok := strings.Cut(trigger, " ")
	if !ok {
		return nil, ErrProgramTriggerInvalid
	}
	switch form {
	case "every":
		if settings == nil {
			settings = DefaultProgramSettings()
		}
		number, found := strings.CutSuffix(value, "h")
		hours, err := strconv.Atoi(number)
		if !found || err != nil || hours < 1 || strconv.Itoa(hours) != number ||
			hours < settings.EveryMinHours || settings.EveryMaxHours < hours ||
			math.MaxInt64/int64(time.Hour) < int64(hours) {
			return nil, ErrProgramTriggerInvalid
		}
		parsed.interval = time.Duration(hours) * time.Hour
		return parsed, nil
	case "daily":
		for day := range parsed.days {
			parsed.days[day] = true
		}
	case "weekly":
		var names string
		names, value, _ = strings.Cut(value, " ")
		for name := range strings.SplitSeq(names, ",") {
			day, ok := programTriggerDay(name)
			if !ok || parsed.days[day] {
				return nil, ErrProgramTriggerInvalid
			}
			parsed.days[day] = true
		}
	case "once":
		var date string
		date, value, _ = strings.Cut(value, " ")
		day, err := time.Parse(time.DateOnly, date)
		if err != nil || day.Year() < 1 {
			return nil, ErrProgramTriggerInvalid
		}
		parsed.date = &day
	default:
		return nil, ErrProgramTriggerInvalid
	}
	at, err := time.Parse("15:04", value)
	if err != nil || len(value) != len("15:04") {
		return nil, ErrProgramTriggerInvalid
	}
	parsed.hour, parsed.minute = at.Hour(), at.Minute()
	return parsed, nil
}

// The three-letter day names in weekday order.
func programTriggerDay(name string) (time.Weekday, bool) {
	for day, short := range [...]string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"} {
		if short == name {
			return time.Weekday(day), true
		}
	}
	return 0, false
}

// The first fire strictly after the supplied instant, or false for an exhausted one-time trigger.
// An hourly interval measures elapsed time from the previous fire. A calendar trigger fires once
// on a matching local date, including when the clocks move back.
func (self *ProgramTrigger) Next(after time.Time) (time.Time, bool) {
	if self == nil || self.location == nil {
		return time.Time{}, false
	}
	if self.interval > 0 {
		return after.In(self.location).Add(self.interval), true
	}
	if self.date != nil {
		if at := self.fireOn(*self.date); at.After(after) {
			return at, true
		}
		return time.Time{}, false
	}
	year, month, day := after.In(self.location).Date()
	date := time.Date(year, month, day, 0, 0, 0, 0, time.UTC)
	// Include the same weekday next week if today's fire already passed.
	for range len(self.days) + 1 {
		if self.days[date.Weekday()] {
			if at := self.fireOn(date); at.After(after) {
				return at, true
			}
		}
		date = date.AddDate(0, 0, 1)
	}
	return time.Time{}, false
}

// Search offset periods from the earliest possible instant. This chooses the first occurrence
// of a repeated minute. For a skipped minute the new period starts after the requested wall time,
// so use the first full minute there, even for a half-hour change or a skipped date.
func (self *ProgramTrigger) fireOn(date time.Time) time.Time {
	wall := time.Date(date.Year(), date.Month(), date.Day(), self.hour, self.minute, 0, 0, time.UTC)
	start := wall.AddDate(0, 0, -1).In(self.location)
	for {
		_, offset := start.Zone()
		at := wall.Add(-time.Duration(offset) * time.Second).In(self.location)
		if at.Before(start) {
			if second := start.Second(); second != 0 {
				return start.Add(time.Minute - time.Duration(second)*time.Second)
			}
			return start
		}
		_, end := start.ZoneBounds()
		// Beyond the zone's transition table a synthetic year boundary may equal start.
		if end.IsZero() || at.Before(end) || !end.After(start) {
			return at
		}
		start = end
	}
}

// A schedule can move between runners. Check the release spelling before loading a location, since
// a host may accept its own files or use a case-insensitive filesystem.
func programTriggerZone(zone string) bool {
	for name := range strings.FieldsSeq(programTriggerZones) {
		if name >= zone {
			return name == zone
		}
	}
	return false
}

// Portable names and links in the release's Go 1.27.4 lib/time/zoneinfo.zip, sorted bytewise.
// Omit Factory, the placeholder for an unconfigured clock. Keep the test's inventory digest in sync.
const programTriggerZones = `
Africa/Abidjan Africa/Accra Africa/Addis_Ababa Africa/Algiers Africa/Asmara Africa/Asmera Africa/Bamako
Africa/Bangui Africa/Banjul Africa/Bissau Africa/Blantyre Africa/Brazzaville Africa/Bujumbura Africa/Cairo
Africa/Casablanca Africa/Ceuta Africa/Conakry Africa/Dakar Africa/Dar_es_Salaam Africa/Djibouti Africa/Douala
Africa/El_Aaiun Africa/Freetown Africa/Gaborone Africa/Harare Africa/Johannesburg Africa/Juba Africa/Kampala
Africa/Khartoum Africa/Kigali Africa/Kinshasa Africa/Lagos Africa/Libreville Africa/Lome Africa/Luanda
Africa/Lubumbashi Africa/Lusaka Africa/Malabo Africa/Maputo Africa/Maseru Africa/Mbabane Africa/Mogadishu
Africa/Monrovia Africa/Nairobi Africa/Ndjamena Africa/Niamey Africa/Nouakchott Africa/Ouagadougou
Africa/Porto-Novo Africa/Sao_Tome Africa/Timbuktu Africa/Tripoli Africa/Tunis Africa/Windhoek America/Adak
America/Anchorage America/Anguilla America/Antigua America/Araguaina America/Argentina/Buenos_Aires
America/Argentina/Catamarca America/Argentina/ComodRivadavia America/Argentina/Cordoba America/Argentina/Jujuy
America/Argentina/La_Rioja America/Argentina/Mendoza America/Argentina/Rio_Gallegos America/Argentina/Salta
America/Argentina/San_Juan America/Argentina/San_Luis America/Argentina/Tucuman America/Argentina/Ushuaia
America/Aruba America/Asuncion America/Atikokan America/Atka America/Bahia America/Bahia_Banderas
America/Barbados America/Belem America/Belize America/Blanc-Sablon America/Boa_Vista America/Bogota
America/Boise America/Buenos_Aires America/Cambridge_Bay America/Campo_Grande America/Cancun America/Caracas
America/Catamarca America/Cayenne America/Cayman America/Chicago America/Chihuahua America/Ciudad_Juarez
America/Coral_Harbour America/Cordoba America/Costa_Rica America/Coyhaique America/Creston America/Cuiaba
America/Curacao America/Danmarkshavn America/Dawson America/Dawson_Creek America/Denver America/Detroit
America/Dominica America/Edmonton America/Eirunepe America/El_Salvador America/Ensenada America/Fort_Nelson
America/Fort_Wayne America/Fortaleza America/Glace_Bay America/Godthab America/Goose_Bay America/Grand_Turk
America/Grenada America/Guadeloupe America/Guatemala America/Guayaquil America/Guyana America/Halifax
America/Havana America/Hermosillo America/Indiana/Indianapolis America/Indiana/Knox America/Indiana/Marengo
America/Indiana/Petersburg America/Indiana/Tell_City America/Indiana/Vevay America/Indiana/Vincennes
America/Indiana/Winamac America/Indianapolis America/Inuvik America/Iqaluit America/Jamaica America/Jujuy
America/Juneau America/Kentucky/Louisville America/Kentucky/Monticello America/Knox_IN America/Kralendijk
America/La_Paz America/Lima America/Los_Angeles America/Louisville America/Lower_Princes America/Maceio
America/Managua America/Manaus America/Marigot America/Martinique America/Matamoros America/Mazatlan
America/Mendoza America/Menominee America/Merida America/Metlakatla America/Mexico_City America/Miquelon
America/Moncton America/Monterrey America/Montevideo America/Montreal America/Montserrat America/Nassau
America/New_York America/Nipigon America/Nome America/Noronha America/North_Dakota/Beulah
America/North_Dakota/Center America/North_Dakota/New_Salem America/Nuuk America/Ojinaga America/Panama
America/Pangnirtung America/Paramaribo America/Phoenix America/Port-au-Prince America/Port_of_Spain
America/Porto_Acre America/Porto_Velho America/Puerto_Rico America/Punta_Arenas America/Rainy_River
America/Rankin_Inlet America/Recife America/Regina America/Resolute America/Rio_Branco America/Rosario
America/Santa_Isabel America/Santarem America/Santiago America/Santo_Domingo America/Sao_Paulo
America/Scoresbysund America/Shiprock America/Sitka America/St_Barthelemy America/St_Johns America/St_Kitts
America/St_Lucia America/St_Thomas America/St_Vincent America/Swift_Current America/Tegucigalpa America/Thule
America/Thunder_Bay America/Tijuana America/Toronto America/Tortola America/Vancouver America/Virgin
America/Whitehorse America/Winnipeg America/Yakutat America/Yellowknife Antarctica/Casey Antarctica/Davis
Antarctica/DumontDUrville Antarctica/Macquarie Antarctica/Mawson Antarctica/McMurdo Antarctica/Palmer
Antarctica/Rothera Antarctica/South_Pole Antarctica/Syowa Antarctica/Troll Antarctica/Vostok
Arctic/Longyearbyen Asia/Aden Asia/Almaty Asia/Amman Asia/Anadyr Asia/Aqtau Asia/Aqtobe Asia/Ashgabat
Asia/Ashkhabad Asia/Atyrau Asia/Baghdad Asia/Bahrain Asia/Baku Asia/Bangkok Asia/Barnaul Asia/Beirut
Asia/Bishkek Asia/Brunei Asia/Calcutta Asia/Chita Asia/Choibalsan Asia/Chongqing Asia/Chungking Asia/Colombo
Asia/Dacca Asia/Damascus Asia/Dhaka Asia/Dili Asia/Dubai Asia/Dushanbe Asia/Famagusta Asia/Gaza Asia/Harbin
Asia/Hebron Asia/Ho_Chi_Minh Asia/Hong_Kong Asia/Hovd Asia/Irkutsk Asia/Istanbul Asia/Jakarta Asia/Jayapura
Asia/Jerusalem Asia/Kabul Asia/Kamchatka Asia/Karachi Asia/Kashgar Asia/Kathmandu Asia/Katmandu Asia/Khandyga
Asia/Kolkata Asia/Krasnoyarsk Asia/Kuala_Lumpur Asia/Kuching Asia/Kuwait Asia/Macao Asia/Macau Asia/Magadan
Asia/Makassar Asia/Manila Asia/Muscat Asia/Nicosia Asia/Novokuznetsk Asia/Novosibirsk Asia/Omsk Asia/Oral
Asia/Phnom_Penh Asia/Pontianak Asia/Pyongyang Asia/Qatar Asia/Qostanay Asia/Qyzylorda Asia/Rangoon Asia/Riyadh
Asia/Saigon Asia/Sakhalin Asia/Samarkand Asia/Seoul Asia/Shanghai Asia/Singapore Asia/Srednekolymsk
Asia/Taipei Asia/Tashkent Asia/Tbilisi Asia/Tehran Asia/Tel_Aviv Asia/Thimbu Asia/Thimphu Asia/Tokyo
Asia/Tomsk Asia/Ujung_Pandang Asia/Ulaanbaatar Asia/Ulan_Bator Asia/Urumqi Asia/Ust-Nera Asia/Vientiane
Asia/Vladivostok Asia/Yakutsk Asia/Yangon Asia/Yekaterinburg Asia/Yerevan Atlantic/Azores Atlantic/Bermuda
Atlantic/Canary Atlantic/Cape_Verde Atlantic/Faeroe Atlantic/Faroe Atlantic/Jan_Mayen Atlantic/Madeira
Atlantic/Reykjavik Atlantic/South_Georgia Atlantic/St_Helena Atlantic/Stanley Australia/ACT Australia/Adelaide
Australia/Brisbane Australia/Broken_Hill Australia/Canberra Australia/Currie Australia/Darwin Australia/Eucla
Australia/Hobart Australia/LHI Australia/Lindeman Australia/Lord_Howe Australia/Melbourne Australia/NSW
Australia/North Australia/Perth Australia/Queensland Australia/South Australia/Sydney Australia/Tasmania
Australia/Victoria Australia/West Australia/Yancowinna Brazil/Acre Brazil/DeNoronha Brazil/East Brazil/West
CET CST6CDT Canada/Atlantic Canada/Central Canada/Eastern Canada/Mountain Canada/Newfoundland Canada/Pacific
Canada/Saskatchewan Canada/Yukon Chile/Continental Chile/EasterIsland Cuba EET EST EST5EDT Egypt Eire Etc/GMT
Etc/GMT+0 Etc/GMT+1 Etc/GMT+10 Etc/GMT+11 Etc/GMT+12 Etc/GMT+2 Etc/GMT+3 Etc/GMT+4 Etc/GMT+5 Etc/GMT+6
Etc/GMT+7 Etc/GMT+8 Etc/GMT+9 Etc/GMT-0 Etc/GMT-1 Etc/GMT-10 Etc/GMT-11 Etc/GMT-12 Etc/GMT-13 Etc/GMT-14
Etc/GMT-2 Etc/GMT-3 Etc/GMT-4 Etc/GMT-5 Etc/GMT-6 Etc/GMT-7 Etc/GMT-8 Etc/GMT-9 Etc/GMT0 Etc/Greenwich Etc/UCT
Etc/UTC Etc/Universal Etc/Zulu Europe/Amsterdam Europe/Andorra Europe/Astrakhan Europe/Athens Europe/Belfast
Europe/Belgrade Europe/Berlin Europe/Bratislava Europe/Brussels Europe/Bucharest Europe/Budapest
Europe/Busingen Europe/Chisinau Europe/Copenhagen Europe/Dublin Europe/Gibraltar Europe/Guernsey
Europe/Helsinki Europe/Isle_of_Man Europe/Istanbul Europe/Jersey Europe/Kaliningrad Europe/Kiev Europe/Kirov
Europe/Kyiv Europe/Lisbon Europe/Ljubljana Europe/London Europe/Luxembourg Europe/Madrid Europe/Malta
Europe/Mariehamn Europe/Minsk Europe/Monaco Europe/Moscow Europe/Nicosia Europe/Oslo Europe/Paris
Europe/Podgorica Europe/Prague Europe/Riga Europe/Rome Europe/Samara Europe/San_Marino Europe/Sarajevo
Europe/Saratov Europe/Simferopol Europe/Skopje Europe/Sofia Europe/Stockholm Europe/Tallinn Europe/Tirane
Europe/Tiraspol Europe/Ulyanovsk Europe/Uzhgorod Europe/Vaduz Europe/Vatican Europe/Vienna Europe/Vilnius
Europe/Volgograd Europe/Warsaw Europe/Zagreb Europe/Zaporozhye Europe/Zurich GB GB-Eire GMT GMT+0 GMT-0 GMT0
Greenwich HST Hongkong Iceland Indian/Antananarivo Indian/Chagos Indian/Christmas Indian/Cocos Indian/Comoro
Indian/Kerguelen Indian/Mahe Indian/Maldives Indian/Mauritius Indian/Mayotte Indian/Reunion Iran Israel
Jamaica Japan Kwajalein Libya MET MST MST7MDT Mexico/BajaNorte Mexico/BajaSur Mexico/General NZ NZ-CHAT Navajo
PRC PST8PDT Pacific/Apia Pacific/Auckland Pacific/Bougainville Pacific/Chatham Pacific/Chuuk Pacific/Easter
Pacific/Efate Pacific/Enderbury Pacific/Fakaofo Pacific/Fiji Pacific/Funafuti Pacific/Galapagos
Pacific/Gambier Pacific/Guadalcanal Pacific/Guam Pacific/Honolulu Pacific/Johnston Pacific/Kanton
Pacific/Kiritimati Pacific/Kosrae Pacific/Kwajalein Pacific/Majuro Pacific/Marquesas Pacific/Midway
Pacific/Nauru Pacific/Niue Pacific/Norfolk Pacific/Noumea Pacific/Pago_Pago Pacific/Palau Pacific/Pitcairn
Pacific/Pohnpei Pacific/Ponape Pacific/Port_Moresby Pacific/Rarotonga Pacific/Saipan Pacific/Samoa
Pacific/Tahiti Pacific/Tarawa Pacific/Tongatapu Pacific/Truk Pacific/Wake Pacific/Wallis Pacific/Yap Poland
Portugal ROC ROK Singapore Turkey UCT US/Alaska US/Aleutian US/Arizona US/Central US/East-Indiana US/Eastern
US/Hawaii US/Indiana-Starke US/Michigan US/Mountain US/Pacific US/Samoa UTC Universal W-SU WET Zulu
`
