#include "vulkan_engine.h"
#include "aes256_cpu.h"
#include "aes256_ctr_spv.h"

#include <dlfcn.h>
#include <vulkan/vulkan.h>
#include <algorithm>
#include <cstring>
#include <mutex>
#include <vector>
#include <cctype>

namespace vault_crypto {
namespace {

std::string toLowerCopy(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return char(std::tolower(c));
    });
    return s;
}

bool isSoftwareGpuName(const std::string& name) {
    std::string low = toLowerCopy(name);
    return low.find("swiftshader") != std::string::npos ||
           low.find("llvmpipe") != std::string::npos ||
           low.find("lavapipe") != std::string::npos ||
           low.find("software") != std::string::npos ||
           low.find("emulator") != std::string::npos;
}

struct PushConstants {
    uint32_t nonce0;
    uint32_t nonce1;
    uint32_t nonce2;
    uint32_t startCounter;
    uint32_t numBlocks;
    uint32_t totalBytes;
};

} // namespace

struct VulkanAesEngine::Impl {
    std::mutex mu;
    void* lib = nullptr;

    PFN_vkGetInstanceProcAddr vkGetInstanceProcAddr = nullptr;
    PFN_vkCreateInstance vkCreateInstance = nullptr;
    PFN_vkDestroyInstance vkDestroyInstance = nullptr;
    PFN_vkEnumeratePhysicalDevices vkEnumeratePhysicalDevices = nullptr;
    PFN_vkGetPhysicalDeviceProperties vkGetPhysicalDeviceProperties = nullptr;
    PFN_vkGetPhysicalDeviceQueueFamilyProperties vkGetPhysicalDeviceQueueFamilyProperties = nullptr;
    PFN_vkGetPhysicalDeviceMemoryProperties vkGetPhysicalDeviceMemoryProperties = nullptr;
    PFN_vkCreateDevice vkCreateDevice = nullptr;
    PFN_vkDestroyDevice vkDestroyDevice = nullptr;
    PFN_vkGetDeviceQueue vkGetDeviceQueue = nullptr;
    PFN_vkCreateShaderModule vkCreateShaderModule = nullptr;
    PFN_vkDestroyShaderModule vkDestroyShaderModule = nullptr;
    PFN_vkCreateDescriptorSetLayout vkCreateDescriptorSetLayout = nullptr;
    PFN_vkDestroyDescriptorSetLayout vkDestroyDescriptorSetLayout = nullptr;
    PFN_vkCreatePipelineLayout vkCreatePipelineLayout = nullptr;
    PFN_vkDestroyPipelineLayout vkDestroyPipelineLayout = nullptr;
    PFN_vkCreateComputePipelines vkCreateComputePipelines = nullptr;
    PFN_vkDestroyPipeline vkDestroyPipeline = nullptr;
    PFN_vkCreateDescriptorPool vkCreateDescriptorPool = nullptr;
    PFN_vkDestroyDescriptorPool vkDestroyDescriptorPool = nullptr;
    PFN_vkAllocateDescriptorSets vkAllocateDescriptorSets = nullptr;
    PFN_vkUpdateDescriptorSets vkUpdateDescriptorSets = nullptr;
    PFN_vkCreateCommandPool vkCreateCommandPool = nullptr;
    PFN_vkDestroyCommandPool vkDestroyCommandPool = nullptr;
    PFN_vkAllocateCommandBuffers vkAllocateCommandBuffers = nullptr;
    PFN_vkResetCommandBuffer vkResetCommandBuffer = nullptr;
    PFN_vkBeginCommandBuffer vkBeginCommandBuffer = nullptr;
    PFN_vkEndCommandBuffer vkEndCommandBuffer = nullptr;
    PFN_vkCmdBindPipeline vkCmdBindPipeline = nullptr;
    PFN_vkCmdBindDescriptorSets vkCmdBindDescriptorSets = nullptr;
    PFN_vkCmdPushConstants vkCmdPushConstants = nullptr;
    PFN_vkCmdDispatch vkCmdDispatch = nullptr;
    PFN_vkCreateBuffer vkCreateBuffer = nullptr;
    PFN_vkDestroyBuffer vkDestroyBuffer = nullptr;
    PFN_vkGetBufferMemoryRequirements vkGetBufferMemoryRequirements = nullptr;
    PFN_vkAllocateMemory vkAllocateMemory = nullptr;
    PFN_vkFreeMemory vkFreeMemory = nullptr;
    PFN_vkBindBufferMemory vkBindBufferMemory = nullptr;
    PFN_vkMapMemory vkMapMemory = nullptr;
    PFN_vkUnmapMemory vkUnmapMemory = nullptr;
    PFN_vkFlushMappedMemoryRanges vkFlushMappedMemoryRanges = nullptr;
    PFN_vkInvalidateMappedMemoryRanges vkInvalidateMappedMemoryRanges = nullptr;
    PFN_vkCreateFence vkCreateFence = nullptr;
    PFN_vkDestroyFence vkDestroyFence = nullptr;
    PFN_vkResetFences vkResetFences = nullptr;
    PFN_vkWaitForFences vkWaitForFences = nullptr;
    PFN_vkQueueSubmit vkQueueSubmit = nullptr;

    VkInstance instance = VK_NULL_HANDLE;
    VkPhysicalDevice physicalDevice = VK_NULL_HANDLE;
    VkPhysicalDeviceMemoryProperties memProps{};
    VkDevice device = VK_NULL_HANDLE;
    VkQueue queue = VK_NULL_HANDLE;
    uint32_t computeQueueFamily = UINT32_MAX;

    VkShaderModule shaderModule = VK_NULL_HANDLE;
    VkDescriptorSetLayout descSetLayout = VK_NULL_HANDLE;
    VkPipelineLayout pipelineLayout = VK_NULL_HANDLE;
    VkPipeline pipeline = VK_NULL_HANDLE;
    VkDescriptorPool descPool = VK_NULL_HANDLE;
    VkDescriptorSet descSet = VK_NULL_HANDLE;
    VkCommandPool cmdPool = VK_NULL_HANDLE;
    VkCommandBuffer cmdBuf = VK_NULL_HANDLE;
    VkFence fence = VK_NULL_HANDLE;

    // Persistent GPU staging buffers (4 MiB data buffer covers 16 x 256 KB chunks in one dispatch)
    static constexpr size_t kMaxDataBufferBytes = 4u * 1024u * 1024u;
    VkBuffer dataBuf = VK_NULL_HANDLE;
    VkDeviceMemory dataMem = VK_NULL_HANDLE;
    void* dataMapped = nullptr;
    bool dataCoherent = false;

    VkBuffer keyBuf = VK_NULL_HANDLE;
    VkDeviceMemory keyMem = VK_NULL_HANDLE;
    void* keyMapped = nullptr;
    bool keyCoherent = false;

    VkBuffer sboxBuf = VK_NULL_HANDLE;
    VkDeviceMemory sboxMem = VK_NULL_HANDLE;
    void* sboxMapped = nullptr;
    bool sboxCoherent = false;

    uint32_t findMemoryType(uint32_t typeBits, VkMemoryPropertyFlags required, bool& isCoherent) const {
        VkMemoryPropertyFlags preferred = required | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
        for (uint32_t i = 0; i < memProps.memoryTypeCount; ++i) {
            if ((typeBits & (1u << i)) &&
                (memProps.memoryTypes[i].propertyFlags & preferred) == preferred) {
                isCoherent = true;
                return i;
            }
        }
        for (uint32_t i = 0; i < memProps.memoryTypeCount; ++i) {
            if ((typeBits & (1u << i)) &&
                (memProps.memoryTypes[i].propertyFlags & required) == required) {
                isCoherent = (memProps.memoryTypes[i].propertyFlags & VK_MEMORY_PROPERTY_HOST_COHERENT_BIT) != 0;
                return i;
            }
        }
        return UINT32_MAX;
    }

    bool createMappedBuffer(
        VkDeviceSize size,
        VkBufferUsageFlags usage,
        VkBuffer& outBuf,
        VkDeviceMemory& outMem,
        void*& outMapped,
        bool& outCoherent
    ) {
        VkBufferCreateInfo bi{};
        bi.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
        bi.size = size;
        bi.usage = usage;
        bi.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
        if (vkCreateBuffer(device, &bi, nullptr, &outBuf) != VK_SUCCESS) return false;

        VkMemoryRequirements req{};
        vkGetBufferMemoryRequirements(device, outBuf, &req);
        uint32_t memIdx = findMemoryType(req.memoryTypeBits, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT, outCoherent);
        if (memIdx == UINT32_MAX) return false;

        VkMemoryAllocateInfo ai{};
        ai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
        ai.allocationSize = req.size;
        ai.memoryTypeIndex = memIdx;
        if (vkAllocateMemory(device, &ai, nullptr, &outMem) != VK_SUCCESS) return false;
        if (vkBindBufferMemory(device, outBuf, outMem, 0) != VK_SUCCESS) return false;
        if (vkMapMemory(device, outMem, 0, VK_WHOLE_SIZE, 0, &outMapped) != VK_SUCCESS) return false;
        return true;
    }

    void destroyBufferPair(VkBuffer& buf, VkDeviceMemory& mem, void*& mapped) {
        if (device != VK_NULL_HANDLE) {
            if (mapped && mem != VK_NULL_HANDLE) {
                vkUnmapMemory(device, mem);
                mapped = nullptr;
            }
            if (buf != VK_NULL_HANDLE) {
                vkDestroyBuffer(device, buf, nullptr);
                buf = VK_NULL_HANDLE;
            }
            if (mem != VK_NULL_HANDLE) {
                vkFreeMemory(device, mem, nullptr);
                mem = VK_NULL_HANDLE;
            }
        }
    }

    void destroyAll() {
        if (device != VK_NULL_HANDLE) {
            if (dataMapped) wipeBytes(dataMapped, kMaxDataBufferBytes);
            if (keyMapped) wipeBytes(keyMapped, 60 * sizeof(uint32_t));
            destroyBufferPair(dataBuf, dataMem, dataMapped);
            destroyBufferPair(keyBuf, keyMem, keyMapped);
            destroyBufferPair(sboxBuf, sboxMem, sboxMapped);
            if (fence != VK_NULL_HANDLE) { vkDestroyFence(device, fence, nullptr); fence = VK_NULL_HANDLE; }
            if (cmdPool != VK_NULL_HANDLE) { vkDestroyCommandPool(device, cmdPool, nullptr); cmdPool = VK_NULL_HANDLE; }
            if (descPool != VK_NULL_HANDLE) { vkDestroyDescriptorPool(device, descPool, nullptr); descPool = VK_NULL_HANDLE; }
            if (pipeline != VK_NULL_HANDLE) { vkDestroyPipeline(device, pipeline, nullptr); pipeline = VK_NULL_HANDLE; }
            if (pipelineLayout != VK_NULL_HANDLE) { vkDestroyPipelineLayout(device, pipelineLayout, nullptr); pipelineLayout = VK_NULL_HANDLE; }
            if (descSetLayout != VK_NULL_HANDLE) { vkDestroyDescriptorSetLayout(device, descSetLayout, nullptr); descSetLayout = VK_NULL_HANDLE; }
            if (shaderModule != VK_NULL_HANDLE) { vkDestroyShaderModule(device, shaderModule, nullptr); shaderModule = VK_NULL_HANDLE; }
            if (vkDestroyDevice) vkDestroyDevice(device, nullptr);
            device = VK_NULL_HANDLE;
        }
        if (instance != VK_NULL_HANDLE && vkDestroyInstance) {
            vkDestroyInstance(instance, nullptr);
            instance = VK_NULL_HANDLE;
        }
        if (lib) {
            dlclose(lib);
            lib = nullptr;
        }
    }
};

VulkanAesEngine::VulkanAesEngine() : impl_(new Impl()) {}

VulkanAesEngine::~VulkanAesEngine() {
    release();
    delete impl_;
    impl_ = nullptr;
}

bool VulkanAesEngine::init(std::string& errorMessage) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    if (ready_) return true;

    impl_->lib = dlopen("libvulkan.so", RTLD_NOW | RTLD_LOCAL);
    if (!impl_->lib) {
        errorMessage = "libvulkan.so not present on device";
        return false;
    }

    impl_->vkGetInstanceProcAddr = reinterpret_cast<PFN_vkGetInstanceProcAddr>(
        dlsym(impl_->lib, "vkGetInstanceProcAddr")
    );
    if (!impl_->vkGetInstanceProcAddr) {
        errorMessage = "vkGetInstanceProcAddr symbol missing";
        impl_->destroyAll();
        return false;
    }

    impl_->vkCreateInstance = reinterpret_cast<PFN_vkCreateInstance>(
        impl_->vkGetInstanceProcAddr(VK_NULL_HANDLE, "vkCreateInstance")
    );
    if (!impl_->vkCreateInstance) {
        errorMessage = "vkCreateInstance unavailable";
        impl_->destroyAll();
        return false;
    }

    VkApplicationInfo appInfo{};
    appInfo.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    appInfo.pApplicationName = "ZeroTraceVault";
    appInfo.applicationVersion = VK_MAKE_VERSION(1, 0, 0);
    appInfo.apiVersion = VK_API_VERSION_1_1;

    VkInstanceCreateInfo ici{};
    ici.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    ici.pApplicationInfo = &appInfo;

    if (impl_->vkCreateInstance(&ici, nullptr, &impl_->instance) != VK_SUCCESS) {
        errorMessage = "vkCreateInstance failed";
        impl_->destroyAll();
        return false;
    }

#define LOAD_INST(fn) impl_->fn = reinterpret_cast<PFN_##fn>(impl_->vkGetInstanceProcAddr(impl_->instance, #fn))
    LOAD_INST(vkDestroyInstance);
    LOAD_INST(vkEnumeratePhysicalDevices);
    LOAD_INST(vkGetPhysicalDeviceProperties);
    LOAD_INST(vkGetPhysicalDeviceQueueFamilyProperties);
    LOAD_INST(vkGetPhysicalDeviceMemoryProperties);
    LOAD_INST(vkCreateDevice);
    LOAD_INST(vkDestroyDevice);
    LOAD_INST(vkGetDeviceQueue);
    LOAD_INST(vkCreateShaderModule);
    LOAD_INST(vkDestroyShaderModule);
    LOAD_INST(vkCreateDescriptorSetLayout);
    LOAD_INST(vkDestroyDescriptorSetLayout);
    LOAD_INST(vkCreatePipelineLayout);
    LOAD_INST(vkDestroyPipelineLayout);
    LOAD_INST(vkCreateComputePipelines);
    LOAD_INST(vkDestroyPipeline);
    LOAD_INST(vkCreateDescriptorPool);
    LOAD_INST(vkDestroyDescriptorPool);
    LOAD_INST(vkAllocateDescriptorSets);
    LOAD_INST(vkUpdateDescriptorSets);
    LOAD_INST(vkCreateCommandPool);
    LOAD_INST(vkDestroyCommandPool);
    LOAD_INST(vkAllocateCommandBuffers);
    LOAD_INST(vkResetCommandBuffer);
    LOAD_INST(vkBeginCommandBuffer);
    LOAD_INST(vkEndCommandBuffer);
    LOAD_INST(vkCmdBindPipeline);
    LOAD_INST(vkCmdBindDescriptorSets);
    LOAD_INST(vkCmdPushConstants);
    LOAD_INST(vkCmdDispatch);
    LOAD_INST(vkCreateBuffer);
    LOAD_INST(vkDestroyBuffer);
    LOAD_INST(vkGetBufferMemoryRequirements);
    LOAD_INST(vkAllocateMemory);
    LOAD_INST(vkFreeMemory);
    LOAD_INST(vkBindBufferMemory);
    LOAD_INST(vkMapMemory);
    LOAD_INST(vkUnmapMemory);
    LOAD_INST(vkFlushMappedMemoryRanges);
    LOAD_INST(vkInvalidateMappedMemoryRanges);
    LOAD_INST(vkCreateFence);
    LOAD_INST(vkDestroyFence);
    LOAD_INST(vkResetFences);
    LOAD_INST(vkWaitForFences);
    LOAD_INST(vkQueueSubmit);
#undef LOAD_INST

    uint32_t gpuCount = 0;
    if (impl_->vkEnumeratePhysicalDevices(impl_->instance, &gpuCount, nullptr) != VK_SUCCESS || gpuCount == 0) {
        errorMessage = "No Vulkan physical devices found";
        impl_->destroyAll();
        return false;
    }

    std::vector<VkPhysicalDevice> gpus(gpuCount);
    impl_->vkEnumeratePhysicalDevices(impl_->instance, &gpuCount, gpus.data());

    // Prefer discrete GPU, then integrated mobile GPU; reject software/CPU emulators per Android NDK guidance
    int bestScore = -1;
    for (auto gpu : gpus) {
        VkPhysicalDeviceProperties props{};
        impl_->vkGetPhysicalDeviceProperties(gpu, &props);
        std::string name(props.deviceName);
        if (props.deviceType == VK_PHYSICAL_DEVICE_TYPE_CPU || isSoftwareGpuName(name)) {
            continue;
        }
        uint32_t qCount = 0;
        impl_->vkGetPhysicalDeviceQueueFamilyProperties(gpu, &qCount, nullptr);
        std::vector<VkQueueFamilyProperties> qProps(qCount);
        impl_->vkGetPhysicalDeviceQueueFamilyProperties(gpu, &qCount, qProps.data());
        uint32_t foundQ = UINT32_MAX;
        for (uint32_t i = 0; i < qCount; ++i) {
            if ((qProps[i].queueFlags & VK_QUEUE_COMPUTE_BIT) != 0) {
                foundQ = i;
                break;
            }
        }
        if (foundQ == UINT32_MAX) continue;
        int score = 10;
        if (props.deviceType == VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU) score = 30;
        else if (props.deviceType == VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU) score = 20;
        if (score > bestScore) {
            bestScore = score;
            impl_->physicalDevice = gpu;
            impl_->computeQueueFamily = foundQ;
            deviceName_ = name;
        }
    }

    if (impl_->physicalDevice == VK_NULL_HANDLE) {
        errorMessage = "No hardware Vulkan compute GPU available (software renderer skipped)";
        impl_->destroyAll();
        return false;
    }

    impl_->vkGetPhysicalDeviceMemoryProperties(impl_->physicalDevice, &impl_->memProps);

    float qPriority = 1.0f;
    VkDeviceQueueCreateInfo qci{};
    qci.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
    qci.queueFamilyIndex = impl_->computeQueueFamily;
    qci.queueCount = 1;
    qci.pQueuePriorities = &qPriority;

    VkDeviceCreateInfo dci{};
    dci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
    dci.queueCreateInfoCount = 1;
    dci.pQueueCreateInfos = &qci;

    if (impl_->vkCreateDevice(impl_->physicalDevice, &dci, nullptr, &impl_->device) != VK_SUCCESS) {
        errorMessage = "vkCreateDevice failed for " + deviceName_;
        impl_->destroyAll();
        return false;
    }
    impl_->vkGetDeviceQueue(impl_->device, impl_->computeQueueFamily, 0, &impl_->queue);

    // Shader module from embedded SPIR-V bytecode
    VkShaderModuleCreateInfo smci{};
    smci.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
    smci.codeSize = kAes256CtrSpvWordCount * sizeof(uint32_t);
    smci.pCode = kAes256CtrSpvWords;
    if (impl_->vkCreateShaderModule(impl_->device, &smci, nullptr, &impl_->shaderModule) != VK_SUCCESS) {
        errorMessage = "vkCreateShaderModule failed";
        impl_->destroyAll();
        return false;
    }

    VkDescriptorSetLayoutBinding bindings[3]{};
    for (uint32_t i = 0; i < 3; ++i) {
        bindings[i].binding = i;
        bindings[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        bindings[i].descriptorCount = 1;
        bindings[i].stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
    }
    VkDescriptorSetLayoutCreateInfo dslci{};
    dslci.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO;
    dslci.bindingCount = 3;
    dslci.pBindings = bindings;
    if (impl_->vkCreateDescriptorSetLayout(impl_->device, &dslci, nullptr, &impl_->descSetLayout) != VK_SUCCESS) {
        errorMessage = "vkCreateDescriptorSetLayout failed";
        impl_->destroyAll();
        return false;
    }

    VkPushConstantRange pcr{};
    pcr.stageFlags = VK_SHADER_STAGE_COMPUTE_BIT;
    pcr.offset = 0;
    pcr.size = sizeof(PushConstants);

    VkPipelineLayoutCreateInfo plci{};
    plci.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO;
    plci.setLayoutCount = 1;
    plci.pSetLayouts = &impl_->descSetLayout;
    plci.pushConstantRangeCount = 1;
    plci.pPushConstantRanges = &pcr;
    if (impl_->vkCreatePipelineLayout(impl_->device, &plci, nullptr, &impl_->pipelineLayout) != VK_SUCCESS) {
        errorMessage = "vkCreatePipelineLayout failed";
        impl_->destroyAll();
        return false;
    }

    VkComputePipelineCreateInfo cpci{};
    cpci.sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO;
    cpci.stage.sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
    cpci.stage.stage = VK_SHADER_STAGE_COMPUTE_BIT;
    cpci.stage.module = impl_->shaderModule;
    cpci.stage.pName = "main";
    cpci.layout = impl_->pipelineLayout;
    if (impl_->vkCreateComputePipelines(impl_->device, VK_NULL_HANDLE, 1, &cpci, nullptr, &impl_->pipeline) != VK_SUCCESS) {
        errorMessage = "vkCreateComputePipelines failed";
        impl_->destroyAll();
        return false;
    }

    // Create mapped SSBOs
    if (!impl_->createMappedBuffer(Impl::kMaxDataBufferBytes, VK_BUFFER_USAGE_STORAGE_BUFFER_BIT,
                                   impl_->dataBuf, impl_->dataMem, impl_->dataMapped, impl_->dataCoherent) ||
        !impl_->createMappedBuffer(60 * sizeof(uint32_t), VK_BUFFER_USAGE_STORAGE_BUFFER_BIT,
                                   impl_->keyBuf, impl_->keyMem, impl_->keyMapped, impl_->keyCoherent) ||
        !impl_->createMappedBuffer(256 * sizeof(uint32_t), VK_BUFFER_USAGE_STORAGE_BUFFER_BIT,
                                   impl_->sboxBuf, impl_->sboxMem, impl_->sboxMapped, impl_->sboxCoherent)) {
        errorMessage = "Failed to allocate Vulkan host-visible SSBOs";
        impl_->destroyAll();
        return false;
    }

    // Upload AES S-Box once
    uint32_t sboxWords[256];
    for (int i = 0; i < 256; ++i) sboxWords[i] = kAesSBox[i];
    std::memcpy(impl_->sboxMapped, sboxWords, sizeof(sboxWords));
    if (!impl_->sboxCoherent) {
        VkMappedMemoryRange mr{VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE, nullptr, impl_->sboxMem, 0, VK_WHOLE_SIZE};
        impl_->vkFlushMappedMemoryRanges(impl_->device, 1, &mr);
    }

    VkDescriptorPoolSize dps{VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 3};
    VkDescriptorPoolCreateInfo dpci{};
    dpci.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO;
    dpci.maxSets = 1;
    dpci.poolSizeCount = 1;
    dpci.pPoolSizes = &dps;
    if (impl_->vkCreateDescriptorPool(impl_->device, &dpci, nullptr, &impl_->descPool) != VK_SUCCESS) {
        errorMessage = "vkCreateDescriptorPool failed";
        impl_->destroyAll();
        return false;
    }

    VkDescriptorSetAllocateInfo dsai{};
    dsai.sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO;
    dsai.descriptorPool = impl_->descPool;
    dsai.descriptorSetCount = 1;
    dsai.pSetLayouts = &impl_->descSetLayout;
    if (impl_->vkAllocateDescriptorSets(impl_->device, &dsai, &impl_->descSet) != VK_SUCCESS) {
        errorMessage = "vkAllocateDescriptorSets failed";
        impl_->destroyAll();
        return false;
    }

    VkDescriptorBufferInfo dbis[3] = {
        {impl_->dataBuf, 0, Impl::kMaxDataBufferBytes},
        {impl_->keyBuf,  0, 60 * sizeof(uint32_t)},
        {impl_->sboxBuf, 0, 256 * sizeof(uint32_t)},
    };
    VkWriteDescriptorSet writes[3]{};
    for (uint32_t i = 0; i < 3; ++i) {
        writes[i].sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET;
        writes[i].dstSet = impl_->descSet;
        writes[i].dstBinding = i;
        writes[i].descriptorCount = 1;
        writes[i].descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER;
        writes[i].pBufferInfo = &dbis[i];
    }
    impl_->vkUpdateDescriptorSets(impl_->device, 3, writes, 0, nullptr);

    VkCommandPoolCreateInfo cmdPci{};
    cmdPci.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO;
    cmdPci.flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT;
    cmdPci.queueFamilyIndex = impl_->computeQueueFamily;
    if (impl_->vkCreateCommandPool(impl_->device, &cmdPci, nullptr, &impl_->cmdPool) != VK_SUCCESS) {
        errorMessage = "vkCreateCommandPool failed";
        impl_->destroyAll();
        return false;
    }

    VkCommandBufferAllocateInfo cbai{};
    cbai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
    cbai.commandPool = impl_->cmdPool;
    cbai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
    cbai.commandBufferCount = 1;
    if (impl_->vkAllocateCommandBuffers(impl_->device, &cbai, &impl_->cmdBuf) != VK_SUCCESS) {
        errorMessage = "vkAllocateCommandBuffers failed";
        impl_->destroyAll();
        return false;
    }

    VkFenceCreateInfo fci{VK_STRUCTURE_TYPE_FENCE_CREATE_INFO, nullptr, 0};
    if (impl_->vkCreateFence(impl_->device, &fci, nullptr, &impl_->fence) != VK_SUCCESS) {
        errorMessage = "vkCreateFence failed";
        impl_->destroyAll();
        return false;
    }

    ready_ = true;
    return true;
}

bool VulkanAesEngine::aes256CtrXor(
    const uint32_t roundKeys[60],
    const uint8_t iv12[12],
    uint32_t startCounter,
    uint8_t* data,
    size_t len,
    std::string& errorMessage
) {
    std::lock_guard<std::mutex> lock(impl_->mu);
    if (!ready_) {
        errorMessage = "Vulkan engine not initialized";
        return false;
    }
    if (len == 0) return true;

    std::memcpy(impl_->keyMapped, roundKeys, 60 * sizeof(uint32_t));
    if (!impl_->keyCoherent) {
        VkMappedMemoryRange mr{VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE, nullptr, impl_->keyMem, 0, VK_WHOLE_SIZE};
        impl_->vkFlushMappedMemoryRanges(impl_->device, 1, &mr);
    }

    uint32_t n0 = loadBe32(iv12);
    uint32_t n1 = loadBe32(iv12 + 4);
    uint32_t n2 = loadBe32(iv12 + 8);

    size_t offset = 0;
    uint32_t counter = startCounter;
    bool ok = true;

    while (offset < len) {
        size_t chunkLen = std::min(len - offset, Impl::kMaxDataBufferBytes);
        uint32_t numBlocks = uint32_t((chunkLen + 15u) / 16u);
        size_t paddedBytes = size_t(numBlocks) * 16u;

        std::memcpy(impl_->dataMapped, data + offset, chunkLen);
        if (paddedBytes > chunkLen) {
            std::memset(static_cast<uint8_t*>(impl_->dataMapped) + chunkLen, 0, paddedBytes - chunkLen);
        }
        if (!impl_->dataCoherent) {
            VkMappedMemoryRange mr{VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE, nullptr, impl_->dataMem, 0, VK_WHOLE_SIZE};
            impl_->vkFlushMappedMemoryRanges(impl_->device, 1, &mr);
        }

        impl_->vkResetCommandBuffer(impl_->cmdBuf, 0);
        VkCommandBufferBeginInfo cbbi{VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO, nullptr, VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT, nullptr};
        if (impl_->vkBeginCommandBuffer(impl_->cmdBuf, &cbbi) != VK_SUCCESS) {
            errorMessage = "vkBeginCommandBuffer failed";
            ok = false;
            break;
        }

        impl_->vkCmdBindPipeline(impl_->cmdBuf, VK_PIPELINE_BIND_POINT_COMPUTE, impl_->pipeline);
        impl_->vkCmdBindDescriptorSets(impl_->cmdBuf, VK_PIPELINE_BIND_POINT_COMPUTE, impl_->pipelineLayout, 0, 1, &impl_->descSet, 0, nullptr);

        PushConstants pc{n0, n1, n2, counter, numBlocks, uint32_t(chunkLen)};
        impl_->vkCmdPushConstants(impl_->cmdBuf, impl_->pipelineLayout, VK_SHADER_STAGE_COMPUTE_BIT, 0, sizeof(pc), &pc);

        uint32_t groupsX = (numBlocks + 127u) / 128u;
        impl_->vkCmdDispatch(impl_->cmdBuf, groupsX, 1, 1);

        if (impl_->vkEndCommandBuffer(impl_->cmdBuf) != VK_SUCCESS) {
            errorMessage = "vkEndCommandBuffer failed";
            ok = false;
            break;
        }

        impl_->vkResetFences(impl_->device, 1, &impl_->fence);
        VkSubmitInfo si{};
        si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
        si.commandBufferCount = 1;
        si.pCommandBuffers = &impl_->cmdBuf;
        if (impl_->vkQueueSubmit(impl_->queue, 1, &si, impl_->fence) != VK_SUCCESS) {
            errorMessage = "vkQueueSubmit failed";
            ok = false;
            break;
        }

        constexpr uint64_t kTimeoutNs = 5ULL * 1000ULL * 1000ULL * 1000ULL;
        VkResult waitRes = impl_->vkWaitForFences(impl_->device, 1, &impl_->fence, VK_TRUE, kTimeoutNs);
        if (waitRes != VK_SUCCESS) {
            errorMessage = "Vulkan compute fence timeout or device lost";
            ok = false;
            break;
        }

        if (!impl_->dataCoherent) {
            VkMappedMemoryRange mr{VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE, nullptr, impl_->dataMem, 0, VK_WHOLE_SIZE};
            impl_->vkInvalidateMappedMemoryRanges(impl_->device, 1, &mr);
        }

        std::memcpy(data + offset, impl_->dataMapped, chunkLen);
        wipeBytes(impl_->dataMapped, paddedBytes);

        offset += chunkLen;
        counter += numBlocks;
    }

    wipeBytes(impl_->keyMapped, 60 * sizeof(uint32_t));
    return ok;
}

void VulkanAesEngine::release() {
    std::lock_guard<std::mutex> lock(impl_->mu);
    impl_->destroyAll();
    ready_ = false;
    deviceName_.clear();
}

} // namespace vault_crypto
