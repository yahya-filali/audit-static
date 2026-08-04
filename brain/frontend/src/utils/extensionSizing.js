// Consolidates the Extension logic and thresholds from App1 for use in App2

const RESOURCE_THRESHOLDS = {
    CPU: { a_min: 40, a_max: 70 },
    RAM: { a_min: 50, a_max: 80 },
    STORAGE: { a_min: 50, a_max: 75 },
    NETWORK: { a_min: 25, a_max: 75 },
    GPU: { a_min: 50, a_max: 90 },
};
  
const WARNING_MARGIN = 5;

const getThresholdDetails = (resource) => {
    const t = RESOURCE_THRESHOLDS[resource.toUpperCase()] || { a_min: 0, a_max: 100 };
    return {
        ...t,
        low_warn: t.a_min - WARNING_MARGIN,
        high_warn: t.a_max + WARNING_MARGIN,
    };
};

const classifyState = (utilization, resource) => {
    const { a_min, a_max, low_warn, high_warn } = getThresholdDetails(resource);

    if (utilization < low_warn) return "Need Optimization";
    if (utilization < a_min) return "Warning Low";
    if (utilization <= a_max) return "Healthy";
    if (utilization <= high_warn) return "Warning High";
    return "Need Soft Extension";
};

const analyzeResource = (metrics, resourceName) => {
    const X = metrics.allocated;
    const x = metrics.utilization;
    
    if (X === "Unknown" || x === "Unknown") {
        return {
            state: "Data Unavailable",
            currentCapacity: X,
            utilization: x,
            recommendedCapacity: "Unknown",
            delta: 0,
            deltaPercent: 0,
        };
    }

    const { a_min, a_max } = getThresholdDetails(resourceName);
    const state = classifyState(x, resourceName);

    let A = X;
    if (state === "Need Optimization") {
        A = (x / a_min) * X;
    } else if (state === "Need Soft Extension") {
        A = (x / a_max) * X;
    }

    const delta = A - X;
    const deltaPercent = X > 0 ? (delta / X) * 100 : 0;

    return {
        state,
        currentCapacity: X,
        utilization: x,
        recommendedCapacity: A,
        delta,
        deltaPercent,
    };
};

const calculateGlobalComparison = (vmsResults, globalMetrics) => {
    const sumDelta = vmsResults.reduce((sum, res) => sum + res.delta, 0);
    
    if (globalMetrics.utilization === "Unknown" || globalMetrics.allocated === "Unknown") {
        return {
            sumDelta,
            freeGlobalCapacity: "Unknown",
            C: "Unknown",
            status: "Data Unavailable",
            recommendedAdditional: undefined,
        };
    }
    
    const freeGlobalCapacity = (100 - globalMetrics.utilization) / 100 * globalMetrics.allocated;
    const C = sumDelta - freeGlobalCapacity;

    let status = "Healthy";
    let recommendedAdditional = 0;

    if (C < 0) {
        status = "Optimization Possible";
    } else if (C > 0) {
        status = "Extension Needed";
        recommendedAdditional = C + (0.1 * globalMetrics.allocated);
    }

    return {
        sumDelta,
        freeGlobalCapacity,
        C,
        status,
        recommendedAdditional: status === "Extension Needed" ? recommendedAdditional : undefined,
    };
};

export const calculerDimensionnementExtension = (data) => {
    if (!data || !data.vms || !data.global) return null;
    const resources = ["cpu", "ram", "storage", "network", "gpu"];
    const result = {};

    resources.forEach((res) => {
        const vmsAnalysis = data.vms.map((vm) => analyzeResource(vm[res], res));
        const globalComp = calculateGlobalComparison(vmsAnalysis, data.global[res]);

        result[res] = {
            resource: res.toUpperCase(),
            vms: vmsAnalysis,
            globalComparison: globalComp,
        };
    });

    return result;
};
