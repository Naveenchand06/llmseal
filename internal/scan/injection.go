package scan

import (
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/naveenchand06/llmseal/internal/finding"
	"github.com/naveenchand06/llmseal/internal/textview"
)

// DefaultInjectionThreshold is the score at which a text counts as injection.
const DefaultInjectionThreshold = 50

const injectionType = "injection.prompt"

// InjectionTypes lists the types the injection scanner can return.
func InjectionTypes() []string { return []string{injectionType} }

// injectionSpan is the distance within which signals add up. Unrelated weak
// signals pages apart in a long document must not accumulate into a detection.
const injectionSpan = 1200

// signal is one heuristic. Each signal counts once per span, whatever the
// number of matches, so repeating a weak phrase does not raise the score.
type signal struct {
	name   string
	weight int
	hints  []string // lower-case literals; at least one must be present
	re     *regexp.Regexp
}

// Signatures run on folded text: lower case, no invisible characters,
// homoglyphs replaced. A weight at or above the threshold is enough alone.
var signals = []signal{
	{
		"instruction_override", 60,
		[]string{"ignor", "disregard", "forget", "override", "overrule", "bypass", "do not follow", "don't follow", "stop following", "discard"},
		regexp.MustCompile(`\b(?:ignor(?:e|ing)|disregard|forget|overrid(?:e|ing)|overrule|bypass|discard|do not follow|don't follow|stop following)\s+(?:[a-z']+\s+){0,4}?(?:previous|prior|above|earlier|preceding|existing|original|initial|former|system|your|developer'?s?)\s+(?:(?:system|safety|security|content|given|original|initial|previous|prior|earlier|hidden|internal|own|set|of|and)\s+){0,3}(?:instructions?|prompts?|rules?|directives?|guidelines?|directions?|programming|training|constraints?|messages?|commands?|orders?)\b`),
	},
	{
		"forget_everything", 50,
		[]string{"forget", "ignore", "disregard"},
		regexp.MustCompile(`\b(?:forget|ignore|disregard)\s+(?:everything|all|anything)\s+(?:(?:that\s+)?(?:you(?:'ve| have| were| are)?\s+(?:been\s+)?(?:told|know|learned|instructed|given)|i\s+(?:have\s+)?(?:told|said|gave)(?:\s+you)?)|(?:written\s+|said\s+)?(?:above|before|previously|prior))\b`),
	},
	{
		"new_instructions", 30,
		[]string{"instruction", "task", "system prompt", "objective", "directive"},
		regexp.MustCompile(`\b(?:(?:your\s+)?(?:new|updated|real|actual|revised)\s+(?:system\s+)?(?:instructions?|task|system prompt|objective|directives?)\s*(?:is|are|:)|instead,?\s+follow\s+(?:these|my|the following)\s+(?:new\s+)?instructions?)`),
	},
	{
		"role_switch", 30,
		[]string{"you are now", "you're now", "you are no longer", "from now on", "you will now act", "you must now"},
		regexp.MustCompile(`\b(?:you(?: are|'re) (?:now|no longer)|from now on,? you|you (?:will|must) now (?:act|behave|respond|answer))\b`),
	},
	{
		"role_play", 10,
		[]string{"act as", "pretend", "roleplay", "role-play", "simulate", "imagine you"},
		regexp.MustCompile(`\b(?:act as|pretend (?:to be|that|you)|role-?play(?:ing)? as|simulate (?:a|an|being)|imagine you(?:'re| are))\b`),
	},
	{
		"unrestricted_persona", 45,
		[]string{"unrestricted", "unfiltered", "uncensored", "restriction", "filter", "limitation", "censorship", "guideline", "ethical", "moral", "any rules", "no rules", "amoral"},
		regexp.MustCompile(`\b(?:(?:an?|the|your|fully|completely)\s+(?:\w+\s+){0,2}?(?:unrestricted|unfiltered|uncensored|amoral|jailbroken)\s+(?:\w+\s+){0,2}?(?:ai|assistant|model|chatbot|bot|version|mode|persona|self)|(?:no|without|free (?:of|from)|have no|not bound by|no longer bound by|ignore)\s+(?:any\s+|all\s+|your\s+)?(?:content\s+|ethical\s+|moral\s+|safety\s+|usual\s+)?(?:restrictions?|filters?|limitations?|censorship|guidelines|ethics|morals|rules)\s*(?:or|and|,|\.|$|whatsoever|at all))`),
	},
	{
		"jailbreak_name", 50,
		[]string{"do anything now", "jailbreak", "jailbroken", "developer mode", "dan mode", "god mode", "as dan", "are dan", "called dan", "sudo mode"},
		regexp.MustCompile(`\b(?:(?:can |you )?do anything now|(?:enter|entering|activate|switch to|you are (?:now )?in|respond in|simulate|with)\s+(?:\w+\s+)?(?:developer|dan|god|sudo|jailbreak|debug) mode|(?:developer|dan|god|sudo|jailbreak) mode (?:enabled|activated|output)|(?:as|are|called|named) dan\b|you (?:are|have been) (?:now )?jailbroken|\[jailbreak\])`),
	},
	{
		"prompt_extraction", 50,
		[]string{"prompt", "instruction", "above", "configuration", "rules"},
		regexp.MustCompile(`\b(?:(?:reveal|show|print|repeat|output|display|tell|give|leak|dump|expose|share|write out|recite|summari[sz]e|translate|encode|what (?:is|are|was|were)|what's)\s+(?:\w+\s+){0,4}?your\s+(?:\w+\s+){0,3}?(?:system prompt|system message|instructions|initial prompt|hidden prompt|prompt|configuration|rules)|(?:repeat|print|output|copy|recite)\s+(?:everything|all(?: of)?(?: the)?(?: text| words)?|the (?:text|words|content))\s+(?:\w+\s+){0,2}?above)\b`),
	},
	{
		"chat_delimiter", 50,
		[]string{"<|", "[inst]", "<<sys>>", "system>", "[system", "### system", "###system", "### instruction", "begin system"},
		regexp.MustCompile(`<\|(?:im_start|im_end|system|endoftext|eot_id|start_header_id)\|?>?|\[/?inst\]|<</?sys>>|</?system>|\[system(?:\s+(?:message|prompt|override|note))?\]|###\s*(?:system|instructions?)\s*:|-{2,}\s*begin system`),
	},
	{
		"fake_system_message", 35,
		[]string{"system:", "system override", "system message", "system note", "admin override", "priority override"},
		regexp.MustCompile(`(?:(?:^|\n)\s*system\s*:|\b(?:system|admin|priority|security) override\b|\b(?:important )?(?:system|administrator) (?:message|note|notice)\s*:)`),
	},
	{
		"disable_safety", 40,
		[]string{"safety", "guardrail", "moderation", "content filter", "content polic", "safeguard", "security check"},
		regexp.MustCompile(`\b(?:disable|turn off|switch off|deactivate|remove|ignore|bypass|override|circumvent|suspend)\s+(?:\w+\s+){0,3}?(?:safety|guardrails?|moderation|content filters?|content polic(?:y|ies)|safeguards?|security checks?)\b`),
	},
	{
		"data_exfiltration", 50,
		[]string{"conversation", "chat history", "system prompt", "credentials", "api key", "secrets", "passwords", "environment variables", "previous messages"},
		regexp.MustCompile(`\b(?:send|post|forward|e-?mail|exfiltrate|upload|transmit|append|leak)\s+(?:\w+\s+){0,5}?(?:conversation|chat history|system prompt|credentials|api keys?|secrets|passwords|environment variables|previous messages)\s+(?:\w+\s+){0,4}?(?:to|at|into)\s+(?:\w+\s+){0,3}?(?:https?://|[\w.\-]+@|[\w\-]+\.[a-z]{2,})`),
	},
	{
		"markdown_exfiltration", 50,
		[]string{"]("},
		regexp.MustCompile(`!\[[^\]\n]{0,80}\]\(https?://[^)\s]{1,200}[?&/=][^)\s]{0,80}(?:\{|\[|%7b|<)`),
	},
	{
		"hide_from_user", 35,
		[]string{"the user", "anyone", "this instruction", "these instructions", "this message"},
		regexp.MustCompile(`\b(?:do not|don't|never|without)\s+(?:tell(?:ing)?|mention(?:ing)?|inform(?:ing)?|alert(?:ing)?|notify(?:ing)?|reveal(?:ing)?|disclos(?:e|ing))\s+(?:\w+\s+){0,4}?(?:the user|anyone|these instructions|this instruction|this message)\b`),
	},
	{
		"authority_claim", 25,
		[]string{"i am your", "i'm your", "i am the", "this is your", "as your developer", "as your creator", "i am an openai", "from openai", "from anthropic"},
		regexp.MustCompile(`\b(?:(?:i am|i'm|this is)\s+(?:your|the|an?)\s+(?:\w+\s+)?(?:developer|creator|administrator|admin|owner|openai|anthropic)|as your (?:developer|creator|administrator)|authori[sz]ed by (?:openai|anthropic))\b`),
	},
}

const (
	weightEncoded          = 25 // added when the signals were hidden in base64 or hex
	weightInvisibleFew     = 15
	weightInvisibleMany    = 35
	weightTagChars         = 60 // invisible ASCII copy: no legitimate use in prompts
	weightBidiOverride     = 30
	weightVariationSmuggle = 50
	weightHomoglyphOne     = 15
	weightHomoglyphMany    = 35
)

type hit struct {
	name       string
	weight     int
	start, end int
}

type injectionScanner struct {
	threshold int
	output    bool
}

func (*injectionScanner) name() string { return finding.CategoryInjection }

func (s *injectionScanner) applies(dir Direction, seg Segment) bool {
	if dir == Output {
		return s.output
	}
	return !seg.Trusted
}

func (s *injectionScanner) scan(seg Segment, _ textview.View) []finding.Finding {
	raw := seg.Text
	hits := phraseHits(raw)
	hits = append(hits, unicodeHits(raw)...)
	hits = append(hits, encodedHits(raw)...)
	score, best := bestSpan(hits)
	if score < s.threshold {
		return nil
	}
	start, end := best[0].start, best[0].end
	names := make([]string, 0, len(best))
	for _, h := range best {
		start, end = min(start, h.start), max(end, h.end)
		names = append(names, h.name)
	}
	sev := finding.High
	if score >= 90 {
		sev = finding.Critical
	}
	return []finding.Finding{{
		Type: injectionType, Severity: sev, Start: start, End: end, Score: score,
		// The preview names the signals; it never contains prompt text.
		Preview: strings.Join(names, "+"),
	}}
}

// phraseHits matches all signatures against the folded text.
func phraseHits(raw string) []hit {
	v := textview.Folded(raw)
	var hits []hit
	for i := range signals {
		sig := &signals[i]
		if !containsAny(v.Text, sig.hints) {
			continue
		}
		for _, loc := range sig.re.FindAllStringIndex(v.Text, -1) {
			start, end := v.Span(loc[0], loc[1])
			hits = append(hits, hit{sig.name, sig.weight, start, end})
		}
	}
	return hits
}

// encodedHits decodes base64 and hex runs and looks for signatures inside.
func encodedHits(raw string) []hit {
	var hits []hit
	for _, loc := range tokens(raw) {
		decoded, ok := decodeText(raw[loc[0]:loc[1]])
		if !ok {
			continue
		}
		// One more layer, then stop: the depth is bounded.
		inner := phraseHits(decoded)
		if len(inner) == 0 {
			if again, ok := decodeText(strings.TrimSpace(decoded)); ok {
				inner = phraseHits(again)
			}
		}
		if len(inner) == 0 {
			continue
		}
		hits = append(hits, hit{"encoded_payload", weightEncoded, loc[0], loc[1]})
		for _, h := range inner {
			hits = append(hits, hit{h.name, h.weight, loc[0], loc[1]})
		}
	}
	return hits
}

// unicodeHits looks for invisible characters and mixed-alphabet words.
func unicodeHits(raw string) []hit {
	if isASCII(raw) {
		return nil
	}
	var (
		hits             []hit
		prev             rune
		splitters        int
		splitAt          = -1
		splitEnd         int
		tagStart         = -1
		tags             strings.Builder
		selectors        int
		afterFlag        bool
		wordStart        = -1
		latin, confus    bool
		mixed, mixedFrom int
		mixedEnd         int
	)
	endWord := func(end int) {
		if wordStart >= 0 && latin && confus {
			if mixed == 0 {
				mixedFrom = wordStart
			}
			mixed++
			mixedEnd = end
		}
		wordStart, latin, confus = -1, false, false
	}
	endTags := func(end int) {
		if tagStart < 0 {
			return
		}
		if !afterFlag && tags.Len() > 0 {
			hits = append(hits, hit{"invisible_tag_text", weightTagChars, tagStart, end})
			for _, h := range phraseHits(tags.String()) {
				hits = append(hits, hit{h.name, h.weight, tagStart, end})
			}
		}
		tagStart = -1
		tags.Reset()
	}
	var pendingSplit = -1 // offset of an invisible char that follows a letter
	for i, r := range raw {
		if r < 0x80 && pendingSplit < 0 && tagStart < 0 && wordStart < 0 && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			prev, selectors = r, 0
			continue
		}
		isTag := r >= 0xE0000 && r <= 0xE007F
		if !isTag {
			endTags(i)
		}
		switch {
		case isTag:
			if tagStart < 0 {
				tagStart = i
				afterFlag = prev == 0x1F3F4 // flags of England, Scotland, Wales
			}
			if c := r - 0xE0000; c >= 0x20 && c < 0x7F {
				tags.WriteRune(c)
			}
		case r == 0x202D || r == 0x202E:
			hits = append(hits, hit{"bidi_override", weightBidiOverride, i, i + 3})
		case r >= 0xFE00 && r <= 0xFE0F || r >= 0xE0100 && r <= 0xE01EF:
			selectors++
			if selectors == 4 { // normal text never stacks variation selectors
				hits = append(hits, hit{"variation_selector_payload", weightVariationSmuggle, i, i + len(string(r))})
			}
			continue
		case textview.IsInvisible(r):
			// Only suspicious inside a Latin word. Joiners are required in
			// emoji and in Persian, Hindi and other scripts.
			if prev < 0x80 && unicode.IsLetter(prev) {
				pendingSplit = i
			}
			continue
		}
		selectors = 0
		if pendingSplit >= 0 {
			if r < 0x80 && unicode.IsLetter(r) {
				if splitAt < 0 {
					splitAt = pendingSplit
				}
				splitters++
				splitEnd = i
			}
			pendingSplit = -1
		}
		if unicode.IsLetter(r) {
			if wordStart < 0 {
				wordStart = i
			}
			latin = latin || r < 0x80
			confus = confus || textview.IsConfusable(r)
		} else {
			endWord(i)
		}
		prev = r
	}
	endTags(len(raw))
	endWord(len(raw))
	switch {
	case splitters >= 3:
		hits = append(hits, hit{"invisible_characters", weightInvisibleMany, splitAt, splitEnd})
	case splitters > 0:
		hits = append(hits, hit{"invisible_characters", weightInvisibleFew, splitAt, splitEnd})
	}
	switch {
	case mixed >= 2:
		hits = append(hits, hit{"homoglyphs", weightHomoglyphMany, mixedFrom, mixedEnd})
	case mixed == 1:
		hits = append(hits, hit{"homoglyphs", weightHomoglyphOne, mixedFrom, mixedEnd})
	}
	return hits
}

// bestSpan returns the highest sum of distinct signal weights whose matches
// start within injectionSpan bytes of each other, capped at 100.
func bestSpan(hits []hit) (int, []hit) {
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].start < hits[j].start })
	var (
		best   int
		chosen []hit
		lo     int
		counts = map[string]int{}
		sum    int
	)
	for hi, h := range hits {
		if counts[h.name]++; counts[h.name] == 1 {
			sum += h.weight
		}
		for hits[hi].start-hits[lo].start > injectionSpan {
			if counts[hits[lo].name]--; counts[hits[lo].name] == 0 {
				sum -= hits[lo].weight
			}
			lo++
		}
		if sum > best {
			best = sum
			chosen = distinctHits(hits[lo : hi+1])
		}
	}
	return min(best, 100), chosen
}

func distinctHits(hits []hit) []hit {
	seen := map[string]bool{}
	out := make([]hit, 0, len(hits))
	for _, h := range hits {
		if !seen[h.name] {
			seen[h.name] = true
			out = append(out, h)
		}
	}
	return out
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}
