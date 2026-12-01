package model

type ConsoleGnbInfoRequest struct {
	Ip   string `json:"ip"`
	Port int    `json:"port"`
}

type ConsoleGnbInfoResponse struct {
	Message string  `json:"message"`
	GnbInfo GnbInfo `json:"gnbInfo"`
}

type GnbInfo struct {
	GnbId   string `json:"gnbId"`
	GnbName string `json:"gnbName"`

	PlmnId string `json:"plmnId"`
	Tac    string `json:"tac"`

	Snssai SnssaiIE `json:"snssai"`

	RanUeList []RanUeInfo `json:"ranUeList"`
	XnUeList  []XnUeInfo  `json:"xnUeList"`

	XnInterface XnInterfaceInfo `json:"xnInterface"`
}

type XnInterfaceInfo struct {
	Enable     bool   `json:"enable"`
	ListenIp   string `json:"listenIp"`
	ListenPort int    `json:"listenPort"`
	DialIp     string `json:"dialIp"`
	DialPort   int    `json:"dialPort"`
}

type SnssaiIE struct {
	Sst string `json:"sst"`
	Sd  string `json:"sd"`
}

type RanUeInfo struct {
	Imsi          string `json:"imsi"`
	NrdcIndicator bool   `json:"nrdcIndicator"`
}

type XnUeInfo struct {
	Imsi string `json:"imsi"`
}

type ConsoleGnbUeNrdcModifyRequest struct {
	Ip   string `json:"ip"`
	Port int    `json:"port"`
	Imsi string `json:"imsi"`
}

type ConsoleGnbUeNrdcModifyResponse struct {
	Message string `json:"message"`
}

type ConsoleGnbUeHandoverResponse struct {
	Message string `json:"message"`
}


// GnbUeXnTargetRequest is sent to a gNB to trigger an NRDC activation or a handover of a UE
// towards the Xn dial target in the request.
type GnbUeXnTargetRequest struct {
	Imsi       string `json:"imsi"`
	XnDialIp   string `json:"xnDialIp"`
	XnDialPort int    `json:"xnDialPort"`
}

// GnbUeN2HandoverRequest is sent to the source gNB to hand a UE over to the target gNB over N2.
// TargetGnbId (3 or 4 bytes of hex) and TargetTac (3 bytes of hex) must match what the target gNB sent in its NG setup.
type GnbUeN2HandoverRequest struct {
	Imsi        string `json:"imsi"`
	TargetGnbId string `json:"targetGnbId"`
	TargetTac   string `json:"targetTac"`
}

// ConsoleGnbUeN2HandoverRequest triggers an N2 handover of a UE on the source gNB (ip/port)
// towards the target gNB identified by its gNB ID and TAC, typically taken from the target gNB's info API.
type ConsoleGnbUeN2HandoverRequest struct {
	Ip   string `json:"ip"`
	Port int    `json:"port"`
	Imsi string `json:"imsi"`

	TargetGnbId string `json:"targetGnbId"`
	TargetTac   string `json:"targetTac"`
}

// ConsoleGnbUeXnTargetRequest triggers an NRDC modify or a handover of a UE on the source gNB (ip/port)
// towards the Xn dial target (xnDialIp/xnDialPort), typically the target gNB's Xn listen address from its xn API.
type ConsoleGnbUeXnTargetRequest struct {
	Ip   string `json:"ip"`
	Port int    `json:"port"`
	Imsi string `json:"imsi"`

	XnDialIp   string `json:"xnDialIp"`
	XnDialPort int    `json:"xnDialPort"`
}

// ConsoleGnbXnRequest asks the console for the Xn listen address of the gNB at ip/port (its API address).
type ConsoleGnbXnRequest struct {
	Ip   string `json:"ip"`
	Port int    `json:"port"`
}

// ConsoleGnbXnResponse is returned by the gNB xn API (and passed through by the console).
type ConsoleGnbXnResponse struct {
	Message     string          `json:"message"`
	XnInterface GnbXnListenInfo `json:"xnInterface"`
}

type GnbXnListenInfo struct {
	Enable     bool   `json:"enable"`
	ListenIp   string `json:"listenIp"`
	ListenPort int    `json:"listenPort"`
}
