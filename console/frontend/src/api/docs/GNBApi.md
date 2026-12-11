# GNBApi

All URIs are relative to *http://127.0.0.1:40104*

|Method | HTTP request | Description|
|------------- | ------------- | -------------|
|[**apiConsoleGnbInfoPost**](#apiconsolegnbinfopost) | **POST** /api/console/gnb/info | Get gNB Info|
|[**apiConsoleGnbUeHandoverN2Post**](#apiconsolegnbuehandovern2post) | **POST** /api/console/gnb/ue/handover/n2 | N2 Handover UE to Target gNB|
|[**apiConsoleGnbUeHandoverTargetPost**](#apiconsolegnbuehandovertargetpost) | **POST** /api/console/gnb/ue/handover/target | Xn Handover UE to Target gNB|
|[**apiConsoleGnbUeNrdcPost**](#apiconsolegnbuenrdcpost) | **POST** /api/console/gnb/ue/nrdc | Modify UE NRDC Status|
|[**apiConsoleGnbUeNrdcTargetPost**](#apiconsolegnbuenrdctargetpost) | **POST** /api/console/gnb/ue/nrdc/target | Modify UE NRDC Status with Target gNB|
|[**apiConsoleGnbXnPost**](#apiconsolegnbxnpost) | **POST** /api/console/gnb/xn | Get gNB Xn Listen Address|

# **apiConsoleGnbInfoPost**
> ApiConsoleGnbInfoPost200Response apiConsoleGnbInfoPost(apiConsoleGnbInfoPostRequest)

Get gNB information with specified IP and port

### Example

```typescript
import {
    GNBApi,
    Configuration,
    ApiConsoleGnbInfoPostRequest
} from './api';

const configuration = new Configuration();
const apiInstance = new GNBApi(configuration);

let apiConsoleGnbInfoPostRequest: ApiConsoleGnbInfoPostRequest; //

const { status, data } = await apiInstance.apiConsoleGnbInfoPost(
    apiConsoleGnbInfoPostRequest
);
```

### Parameters

|Name | Type | Description  | Notes|
|------------- | ------------- | ------------- | -------------|
| **apiConsoleGnbInfoPostRequest** | **ApiConsoleGnbInfoPostRequest**|  | |


### Return type

**ApiConsoleGnbInfoPost200Response**

### Authorization

[BearerAuth](../README.md#BearerAuth)

### HTTP request headers

 - **Content-Type**: application/json
 - **Accept**: application/json


### HTTP response details
| Status code | Description | Response headers |
|-------------|-------------|------------------|
|**200** | Get gNB info successful |  -  |
|**400** | Invalid request format |  -  |
|**401** | Authentication failed |  -  |
|**500** | Internal server error |  -  |

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)

# **apiConsoleGnbUeHandoverN2Post**
> MessageResponse apiConsoleGnbUeHandoverN2Post(n2HandoverRequest)

Hand over a single connection UE from the source gNB to the target gNB over N2, through the AMF. The target gNB is identified by its gNB ID and TAC, as in its NG setup; get them from /api/console/gnb/info of the target gNB. Whether the target gNB is served by the same AMF or another AMF is decided by the core network.

### Example

```typescript
import {
    GNBApi,
    Configuration,
    N2HandoverRequest
} from './api';

const configuration = new Configuration();
const apiInstance = new GNBApi(configuration);

let n2HandoverRequest: N2HandoverRequest; //

const { status, data } = await apiInstance.apiConsoleGnbUeHandoverN2Post(
    n2HandoverRequest
);
```

### Parameters

|Name | Type | Description  | Notes|
|------------- | ------------- | ------------- | -------------|
| **n2HandoverRequest** | **N2HandoverRequest**|  | |


### Return type

**MessageResponse**

### Authorization

[BearerAuth](../README.md#BearerAuth)

### HTTP request headers

 - **Content-Type**: application/json
 - **Accept**: application/json


### HTTP response details
| Status code | Description | Response headers |
|-------------|-------------|------------------|
|**200** | Handover successful |  -  |
|**400** | Invalid request, invalid target gNB ID or TAC, or UE in NRDC |  -  |
|**401** | Authentication failed |  -  |
|**404** | UE not found |  -  |
|**409** | UE is already in a handover |  -  |
|**500** | Handover failed, e.g. handover preparation failure from the AMF |  -  |

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)

# **apiConsoleGnbUeHandoverTargetPost**
> MessageResponse apiConsoleGnbUeHandoverTargetPost(xnTargetRequest)

Hand over a single connection UE from the source gNB to the gNB at the Xn dial target in the request. Get the target gNB\'s Xn listen address from /api/console/gnb/xn and pass it as xnDialIp/xnDialPort.

### Example

```typescript
import {
    GNBApi,
    Configuration,
    XnTargetRequest
} from './api';

const configuration = new Configuration();
const apiInstance = new GNBApi(configuration);

let xnTargetRequest: XnTargetRequest; //

const { status, data } = await apiInstance.apiConsoleGnbUeHandoverTargetPost(
    xnTargetRequest
);
```

### Parameters

|Name | Type | Description  | Notes|
|------------- | ------------- | ------------- | -------------|
| **xnTargetRequest** | **XnTargetRequest**|  | |


### Return type

**MessageResponse**

### Authorization

[BearerAuth](../README.md#BearerAuth)

### HTTP request headers

 - **Content-Type**: application/json
 - **Accept**: application/json


### HTTP response details
| Status code | Description | Response headers |
|-------------|-------------|------------------|
|**200** | Handover successful |  -  |
|**400** | Invalid request, UE in NRDC, Xn disabled on the source gNB, or the Xn dial target is not dialable |  -  |
|**401** | Authentication failed |  -  |
|**404** | UE not found |  -  |
|**409** | UE is already in a handover |  -  |
|**500** | Handover failed |  -  |

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)

# **apiConsoleGnbUeNrdcPost**
> ApiConsoleGnbUeNrdcPost200Response apiConsoleGnbUeNrdcPost(apiConsoleGnbUeNrdcPostRequest)

Toggle the NRDC status of a UE without an Xn dial target. Use it to turn off NRDC (the master gNB releases the secondary gNB bound to the UE), or to toggle NRDC on a static NRDC gNB, which uses its config Xn peer. To turn on dynamic NRDC, use /api/console/gnb/ue/nrdc/target.

### Example

```typescript
import {
    GNBApi,
    Configuration,
    ApiConsoleGnbUeNrdcPostRequest
} from './api';

const configuration = new Configuration();
const apiInstance = new GNBApi(configuration);

let apiConsoleGnbUeNrdcPostRequest: ApiConsoleGnbUeNrdcPostRequest; //

const { status, data } = await apiInstance.apiConsoleGnbUeNrdcPost(
    apiConsoleGnbUeNrdcPostRequest
);
```

### Parameters

|Name | Type | Description  | Notes|
|------------- | ------------- | ------------- | -------------|
| **apiConsoleGnbUeNrdcPostRequest** | **ApiConsoleGnbUeNrdcPostRequest**|  | |


### Return type

**ApiConsoleGnbUeNrdcPost200Response**

### Authorization

[BearerAuth](../README.md#BearerAuth)

### HTTP request headers

 - **Content-Type**: application/json
 - **Accept**: application/json


### HTTP response details
| Status code | Description | Response headers |
|-------------|-------------|------------------|
|**200** | NRDC modification successful |  -  |
|**400** | Invalid request format |  -  |
|**401** | Authentication failed |  -  |
|**404** | UE not found |  -  |
|**500** | Internal server error |  -  |

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)

# **apiConsoleGnbUeNrdcTargetPost**
> MessageResponse apiConsoleGnbUeNrdcTargetPost(xnTargetRequest)

Toggle the NRDC status of a UE with the Xn dial target in the request as the secondary gNB. On deactivation, the target must be the secondary gNB the UE is currently using.

### Example

```typescript
import {
    GNBApi,
    Configuration,
    XnTargetRequest
} from './api';

const configuration = new Configuration();
const apiInstance = new GNBApi(configuration);

let xnTargetRequest: XnTargetRequest; //

const { status, data } = await apiInstance.apiConsoleGnbUeNrdcTargetPost(
    xnTargetRequest
);
```

### Parameters

|Name | Type | Description  | Notes|
|------------- | ------------- | ------------- | -------------|
| **xnTargetRequest** | **XnTargetRequest**|  | |


### Return type

**MessageResponse**

### Authorization

[BearerAuth](../README.md#BearerAuth)

### HTTP request headers

 - **Content-Type**: application/json
 - **Accept**: application/json


### HTTP response details
| Status code | Description | Response headers |
|-------------|-------------|------------------|
|**200** | NRDC modification successful |  -  |
|**400** | Invalid request, or the Xn dial target is not dialable |  -  |
|**401** | Authentication failed |  -  |
|**404** | UE not found |  -  |
|**409** | UE is in handover, or NRDC deactivation targets a gNB other than the current secondary gNB |  -  |
|**500** | NRDC modification failed |  -  |

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)

# **apiConsoleGnbXnPost**
> ApiConsoleGnbXnPost200Response apiConsoleGnbXnPost(apiConsoleGnbXnPostRequest)

Get the Xn listen address of a gNB, used as the Xn dial target of another gNB

### Example

```typescript
import {
    GNBApi,
    Configuration,
    ApiConsoleGnbXnPostRequest
} from './api';

const configuration = new Configuration();
const apiInstance = new GNBApi(configuration);

let apiConsoleGnbXnPostRequest: ApiConsoleGnbXnPostRequest; //

const { status, data } = await apiInstance.apiConsoleGnbXnPost(
    apiConsoleGnbXnPostRequest
);
```

### Parameters

|Name | Type | Description  | Notes|
|------------- | ------------- | ------------- | -------------|
| **apiConsoleGnbXnPostRequest** | **ApiConsoleGnbXnPostRequest**|  | |


### Return type

**ApiConsoleGnbXnPost200Response**

### Authorization

[BearerAuth](../README.md#BearerAuth)

### HTTP request headers

 - **Content-Type**: application/json
 - **Accept**: application/json


### HTTP response details
| Status code | Description | Response headers |
|-------------|-------------|------------------|
|**200** | Get gNB Xn listen address successful |  -  |
|**400** | Invalid request format |  -  |
|**401** | Authentication failed |  -  |
|**500** | Internal server error |  -  |

[[Back to top]](#) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to Model list]](../README.md#documentation-for-models) [[Back to README]](../README.md)

