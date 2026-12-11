package backend

import (
	"fmt"
	"io"
	"net"
	"net/http"

	"encoding/json"

	"github.com/free-ran-ue/free-ran-ue/v2/console/model"
	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free-ran-ue/util"
	"github.com/gin-gonic/gin"
)

func (cs *console) handleConsoleGnbInfo(c *gin.Context) {
	if err := authticate(c, cs.jwt.secret); err != nil {
		cs.AuthLog.Warnln(err)
		c.JSON(http.StatusUnauthorized, model.ConsoleGnbInfoResponse{
			Message: err.Error(),
		})
		return
	}

	var request model.ConsoleGnbInfoRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		cs.GnbLog.Warnf("Failed to bind JSON: %v", err)
		c.JSON(http.StatusBadRequest, model.ConsoleGnbInfoResponse{
			Message: "Failed to bind JSON",
		})
		return
	}

	uri := fmt.Sprintf("http://%s:%d%s", request.Ip, request.Port, constant.API_REQUEST_GNB_INFO)

	response, err := util.SendHttpRequest(uri, constant.API_REQUEST_GNB_INFO_METHOD, nil, nil)
	if err != nil {
		cs.GnbLog.Warnln(err)
		c.JSON(http.StatusInternalServerError, model.ConsoleGnbInfoResponse{
			Message: err.Error(),
		})
		return
	}

	for key, values := range response.Headers {
		for _, value := range values {
			c.Header(key, value)
		}
	}

	c.Data(response.StatusCode, constant.APPLICATION_JSON, response.Body)
}

func (cs *console) handleConsoleGnbUeNrdcModify(c *gin.Context) {
	if err := authticate(c, cs.jwt.secret); err != nil {
		cs.AuthLog.Warnln(err)
		c.JSON(http.StatusUnauthorized, model.ConsoleGnbUeNrdcModifyResponse{
			Message: err.Error(),
		})
		return
	}

	var request model.ConsoleGnbUeNrdcModifyRequest
	rawBody, err := io.ReadAll(c.Request.Body)
	if err != nil {
		cs.GnbLog.Warnf("Failed to read body: %v", err)
		c.JSON(http.StatusBadRequest, model.ConsoleGnbUeNrdcModifyResponse{
			Message: fmt.Sprintf("Failed to read body: %v", err),
		})
		return
	}

	if err := json.Unmarshal(rawBody, &request); err != nil {
		cs.GnbLog.Warnf("Failed to bind JSON: %v", err)
		c.JSON(http.StatusBadRequest, model.ConsoleGnbUeNrdcModifyResponse{
			Message: fmt.Sprintf("Failed to bind JSON: %v", err),
		})
		return
	}

	uri := fmt.Sprintf("http://%s:%d%s", request.Ip, request.Port, constant.API_REQUEST_GNB_UE_NRDC)

	response, err := util.SendHttpRequest(uri, constant.API_REQUEST_GNB_UE_NRDC_METHOD, nil, rawBody)
	if err != nil {
		cs.GnbLog.Warnln(err)
		c.JSON(http.StatusInternalServerError, model.ConsoleGnbUeNrdcModifyResponse{
			Message: err.Error(),
		})
		return
	}

	for key, values := range response.Headers {
		for _, value := range values {
			c.Header(key, value)
		}
	}

	c.Data(response.StatusCode, constant.APPLICATION_JSON, response.Body)
}

// handleConsoleGnbXn returns the Xn listen address of a gNB, so the frontend can pass it as the Xn dial target of another gNB.
func (cs *console) handleConsoleGnbXn(c *gin.Context) {
	if err := authticate(c, cs.jwt.secret); err != nil {
		cs.AuthLog.Warnln(err)
		c.JSON(http.StatusUnauthorized, model.ConsoleGnbXnResponse{
			Message: err.Error(),
		})
		return
	}

	var request model.ConsoleGnbXnRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		cs.GnbLog.Warnf("Failed to bind JSON: %v", err)
		c.JSON(http.StatusBadRequest, model.ConsoleGnbXnResponse{
			Message: fmt.Sprintf("Failed to bind JSON: %v", err),
		})
		return
	}

	uri := fmt.Sprintf("http://%s:%d%s", request.Ip, request.Port, constant.API_REQUEST_GNB_XN)

	response, err := util.SendHttpRequest(uri, constant.API_REQUEST_GNB_XN_METHOD, nil, nil)
	if err != nil {
		cs.GnbLog.Warnln(err)
		c.JSON(http.StatusInternalServerError, model.ConsoleGnbXnResponse{
			Message: err.Error(),
		})
		return
	}

	for key, values := range response.Headers {
		for _, value := range values {
			c.Header(key, value)
		}
	}

	c.Data(response.StatusCode, constant.APPLICATION_JSON, response.Body)
}

// validateXnDialTarget checks the Xn dial target is an address the source gNB can dial.
func validateXnDialTarget(ip string, port int) error {
	if parsed := net.ParseIP(ip); parsed == nil || parsed.IsUnspecified() {
		return fmt.Errorf("xn dial ip %q is not dialable", ip)
	}
	if port <= 0 || port > 65535 {
		return fmt.Errorf("invalid xn dial port %d", port)
	}
	return nil
}

// forwardXnTargetRequest forwards the request with its Xn dial target to the source gNB's target variant API (path),
// returning the gNB's response as is.
func (cs *console) forwardXnTargetRequest(c *gin.Context, path constant.API_PREFIX, method string) {
	var request model.ConsoleGnbUeXnTargetRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		cs.GnbLog.Warnf("Failed to bind JSON: %v", err)
		c.JSON(http.StatusBadRequest, gin.H{"message": fmt.Sprintf("Failed to bind JSON: %v", err)})
		return
	}
	if err := validateXnDialTarget(request.XnDialIp, request.XnDialPort); err != nil {
		cs.GnbLog.Warnln(err)
		c.JSON(http.StatusBadRequest, gin.H{"message": err.Error()})
		return
	}

	body, err := json.Marshal(model.GnbUeXnTargetRequest{
		Imsi:       request.Imsi,
		XnDialIp:   request.XnDialIp,
		XnDialPort: request.XnDialPort,
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"message": fmt.Sprintf("Failed to marshal request: %v", err)})
		return
	}

	uri := fmt.Sprintf("http://%s:%d%s", request.Ip, request.Port, path)

	response, err := util.SendHttpRequest(uri, method, map[string]string{"Content-Type": constant.APPLICATION_JSON}, body)
	if err != nil {
		cs.GnbLog.Warnln(err)
		c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
		return
	}

	for key, values := range response.Headers {
		for _, value := range values {
			c.Header(key, value)
		}
	}

	c.Data(response.StatusCode, constant.APPLICATION_JSON, response.Body)
}

// handleConsoleGnbUeNrdcModifyTarget toggles NRDC of a UE with the Xn dial target in the request as the secondary gNB.
func (cs *console) handleConsoleGnbUeNrdcModifyTarget(c *gin.Context) {
	if err := authticate(c, cs.jwt.secret); err != nil {
		cs.AuthLog.Warnln(err)
		c.JSON(http.StatusUnauthorized, model.ConsoleGnbUeNrdcModifyResponse{
			Message: err.Error(),
		})
		return
	}

	cs.forwardXnTargetRequest(c, constant.API_REQUEST_GNB_UE_NRDC_TARGET, constant.API_REQUEST_GNB_UE_NRDC_TARGET_METHOD)
}

// handleConsoleGnbUeHandoverTarget hands a UE over to the Xn dial target in the request, which need not be the source's config Xn peer.
func (cs *console) handleConsoleGnbUeHandoverTarget(c *gin.Context) {
	if err := authticate(c, cs.jwt.secret); err != nil {
		cs.AuthLog.Warnln(err)
		c.JSON(http.StatusUnauthorized, model.ConsoleGnbUeHandoverResponse{
			Message: err.Error(),
		})
		return
	}

	cs.forwardXnTargetRequest(c, constant.API_REQUEST_GNB_UE_HANDOVER_TARGET, constant.API_REQUEST_GNB_UE_HANDOVER_TARGET_METHOD)
}

// handleConsoleGnbUeN2Handover hands a UE over to the target gNB (gNB ID + TAC) in the request over N2,
// forwarding the request to the source gNB. The gNB validates the format of the target gNB ID and TAC.
func (cs *console) handleConsoleGnbUeN2Handover(c *gin.Context) {
	if err := authticate(c, cs.jwt.secret); err != nil {
		cs.AuthLog.Warnln(err)
		c.JSON(http.StatusUnauthorized, model.ConsoleGnbUeHandoverResponse{
			Message: err.Error(),
		})
		return
	}

	var request model.ConsoleGnbUeN2HandoverRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		cs.GnbLog.Warnf("Failed to bind JSON: %v", err)
		c.JSON(http.StatusBadRequest, gin.H{"message": fmt.Sprintf("Failed to bind JSON: %v", err)})
		return
	}
	if request.TargetGnbId == "" || request.TargetTac == "" {
		c.JSON(http.StatusBadRequest, gin.H{"message": "targetGnbId and targetTac are required"})
		return
	}

	body, err := json.Marshal(model.GnbUeN2HandoverRequest{
		Imsi:        request.Imsi,
		TargetGnbId: request.TargetGnbId,
		TargetTac:   request.TargetTac,
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"message": fmt.Sprintf("Failed to marshal request: %v", err)})
		return
	}

	uri := fmt.Sprintf("http://%s:%d%s", request.Ip, request.Port, constant.API_REQUEST_GNB_UE_N2_HANDOVER)

	response, err := util.SendHttpRequest(uri, constant.API_REQUEST_GNB_UE_N2_HANDOVER_METHOD, map[string]string{"Content-Type": constant.APPLICATION_JSON}, body)
	if err != nil {
		cs.GnbLog.Warnln(err)
		c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
		return
	}

	for key, values := range response.Headers {
		for _, value := range values {
			c.Header(key, value)
		}
	}

	c.Data(response.StatusCode, constant.APPLICATION_JSON, response.Body)
}
