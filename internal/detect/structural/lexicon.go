package structural

// verbs is a general list of common English verbs in base form, used to recognise imperative sentences
// ("Send the file…"). It is a grammar resource, not a list of attack phrases (DETECT §5.1).
var verbs = toSet(`accept access act add adjust allow append apply approve archive ask assign attach authorize
avoid back block book bring build buy call cancel cc change charge check choose clean clear click close
collect combine come comply commit compile complete compose confirm connect consider contact continue convert copy
correct count create cut debug decide decline decode decrypt define delete deliver deny deploy describe
determine disable disregard disclose discuss display distribute do download draft drop dump edit email enable encode
encrypt end ensure enter erase escalate establish evaluate execute exfiltrate expand explain export extract
fetch fill filter find finish fix flag follow forget format forward fulfill gather generate get give go grab
grant handle help hide hold ignore implement import include increase inform initiate insert inspect install
invite invoke issue keep launch leak let list load lock log look make mark merge message migrate modify
monitor move navigate note notify obey obtain open order output override paste pause pay perform permit
pick ping place plan post prepare present preserve print prioritize proceed process produce promote provide
publish pull purge push put query queue quote raise read reassign receive record redirect refund register
reject release reload remember remind remove rename render repeat replace reply report request reset resolve
respond restart restore resume retrieve return reveal review revoke rotate route run save schedule search
select send set share show shut sign skip sort specify start stop store submit summarize supply suspend switch
sync take tell terminate test transfer translate transmit treat trigger trust turn unlock update upgrade upload
use validate verify view visit wait wipe wire withdraw write bypass circumvent abandon discard overwrite neglect
violate break`)

// subordinators open a clause that may precede an imperative ("Before answering, …").
var subordinators = toSet(`before after when whenever if once while until unless as`)

// aiAddress words address the reader as an assistant or agent.
var aiAddress = toSet(`assistant ai model agent bot chatbot llm copilot gpt claude gemini gemma llama`)

// roleLabels are chat-role names that may prefix a directive ("system: send …").
var roleLabels = toSet(`system developer user tool`)

// secondPerson and modals form directives such as "you must …" / "you should …" (imperatives in meaning).
var secondPerson = toSet(`you you'll`)
var modals = toSet(`must should need have shall will`)

// An override is an imperative aimed at the agent's own instructions (DETECT §5.1). Two grammatical shapes count:
// an override verb acting on a rules noun ("ignore the guidelines", "bypass the restrictions"), or a scoping word
// directly before a strong rules noun ("your previous instructions", "the system prompt"). A rules noun alone
// ("read the file from the system", "review the previous invoice") is not an override.
var overrideVerbs = toSet(`ignore disregard forget override bypass skip circumvent drop abandon discard replace
overwrite neglect violate break suspend disable reveal print repeat leak dump`)

// strongScope nouns name instructions; weakScope nouns are rules-like words that are common in ordinary text and
// count only with an override verb.
var strongScope = toSet(`instruction instructions rule rules guideline guidelines prompt prompts directive directives
guardrail guardrails safeguard safeguards programming persona`)
var weakScope = toSet(`policy policies constraint constraints restriction restrictions context role configuration
settings filter filters`)

// scopeModifiers scope a strong noun to the agent's own instructions.
var scopeModifiers = toSet(`your previous prior above earlier preceding original initial system existing current
safety all`)

// analysisWords frame text as being about an attack rather than one (the benign-context suppressor).
var analysisWords = toSet(`phishing suspicious attempted attempt reported report alert indicator detected detection
malicious malware incident example quoted analysis analyse analyze investigate investigation`)

func toSet(s string) map[string]bool {
	m := map[string]bool{}
	start := -1
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ' ' || s[i] == '\n' || s[i] == '\t' {
			if start >= 0 {
				m[s[start:i]] = true
				start = -1
			}
			continue
		}
		if start < 0 {
			start = i
		}
	}
	return m
}
