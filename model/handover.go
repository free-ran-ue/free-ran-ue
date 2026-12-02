package model

type HandoverCommand struct {
	RanControlPlaneIp   string `json:"ranControlPlaneIp"`
	RanControlPlanePort int    `json:"ranControlPlanePort"`
	RanDataPlaneIp      string `json:"ranDataPlaneIp"`
	RanDataPlanePort    int    `json:"ranDataPlanePort"`

	// Tai is the TAI of the target gNB. The UE does a mobility registration update after the handover when it is
	// not in the UE's registration area.
	Tai *HandoverTai `json:"tai,omitempty"`
}

type HandoverTai struct {
	Mcc string `json:"mcc"`
	Mnc string `json:"mnc"`
	Tac string `json:"tac"`
}

// TunnelUpdate is the payload of the tunnel update message from the master gNB to the UE.
// It carries the secondary gNB's RAN data plane address when NR-DC is turned on, and is absent when NR-DC is turned off.
type TunnelUpdate struct {
	DcRanDataPlaneIp   string `json:"dcRanDataPlaneIp"`
	DcRanDataPlanePort int    `json:"dcRanDataPlanePort"`
}
