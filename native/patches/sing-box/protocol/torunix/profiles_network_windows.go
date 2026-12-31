package torunix

import "golang.org/x/sys/windows"

func init() {
	desktopLink = func(_ string, index int) string {
		i := uint32(index)
		if i == 0 {
			// This only queries the local routing table. It sends no packets.
			if windows.GetBestInterfaceEx(&windows.SockaddrInet4{Addr: [4]byte{192, 0, 2, 1}}, &i) != nil {
				return ""
			}
		}
		row := windows.MibIfRow2{InterfaceIndex: i}
		if windows.GetIfEntry2Ex(0, &row) != nil {
			return ""
		}
		switch row.Type {
		case 71:
			return wifiLink // IF_TYPE_IEEE80211
		case 243, 244:
			return mobileLink // WWANPP and WWANPP2
		case 6:
			return wiredLink
		}
		return ""
	}
}
